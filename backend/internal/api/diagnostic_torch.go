package api

import (
	"container/heap"
	"encoding/binary"
	"errors"
	"net/netip"
	"sort"
	"strconv"
)

var torchIPProtocolNames = func() [256]string {
	names := [256]string{
		1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP",
		58: "ICMPv6", 89: "OSPF", 132: "SCTP",
	}
	for number, name := range names {
		if name == "" {
			names[number] = "IP " + strconv.Itoa(number)
		}
	}
	return names
}()

type torchFlow struct {
	Source          string  `json:"source"`
	Destination     string  `json:"destination"`
	Protocol        string  `json:"protocol"`
	SourcePort      uint16  `json:"source_port"`
	DestinationPort uint16  `json:"destination_port"`
	Packets         uint64  `json:"packets"`
	Bytes           uint64  `json:"bytes"`
	Bitrate         float64 `json:"bitrate"`
}
type torchKey struct {
	source, destination         netip.Addr
	protocol                    byte
	family                      uint16
	sourcePort, destinationPort uint16
}

// Поток занимает около 250 байт: предел держит таблицу в пределах 30 МБ.
const maxTorchFlows = 100_000

type torchReader struct {
	pending          []byte
	order            binary.ByteOrder
	link             uint32
	flows            map[torchKey]*torchFlow
	packets, skipped uint64
	// Потоки сверх maxTorchFlows считаются вместе.
	otherPackets, otherBytes uint64
}

func newTorchReader() *torchReader { return &torchReader{flows: make(map[torchKey]*torchFlow)} }

func pcapOrder(data []byte) binary.ByteOrder {
	if len(data) < 24 {
		return nil
	}
	switch string(data[:4]) {
	case "\xd4\xc3\xb2\xa1", "\x4d\x3c\xb2\xa1":
		return binary.LittleEndian
	case "\xa1\xb2\xc3\xd4", "\xa1\xb2\x3c\x4d":
		return binary.BigEndian
	}
	return nil
}
func completePCAP(data []byte) []byte {
	order := pcapOrder(data)
	if order == nil {
		return nil
	}
	at := 24
	for at+16 <= len(data) {
		n := int(order.Uint32(data[at+8 : at+12]))
		if n > 65535 || at+16+n > len(data) {
			break
		}
		at += 16 + n
	}
	return data[:at]
}

// Streaming parser holds only one incomplete packet and flow counters.
// It never retains payloads once their headers have been counted.
func (t *torchReader) Write(data []byte) (int, error) {
	n := len(data)
	t.pending = append(t.pending, data...)
	if t.order == nil {
		if len(t.pending) < 24 {
			return n, nil
		}
		t.order = pcapOrder(t.pending)
		if t.order == nil {
			return 0, errors.New("неподдерживаемый формат PCAP")
		}
		t.link = t.order.Uint32(t.pending[20:24]) & 0xffff
		switch t.link {
		case 1, 101, 113, 276:
		default:
			return 0, errors.New("тип интерфейса не поддерживает Torch")
		}
		t.pending = t.pending[24:]
	}
	at := 0
	for at+16 <= len(t.pending) {
		length := int(t.order.Uint32(t.pending[at+8 : at+12]))
		if length > 65535 {
			return 0, errors.New("повреждённый пакет PCAP")
		}
		if at+16+length > len(t.pending) {
			break
		}
		wire := t.order.Uint32(t.pending[at+12 : at+16])
		t.packet(t.pending[at+16:at+16+length], wire)
		at += 16 + length
	}
	copy(t.pending, t.pending[at:])
	t.pending = t.pending[:len(t.pending)-at]
	return n, nil
}
func (t *torchReader) packet(p []byte, wire uint32) {
	t.packets++
	offset := 0
	ether := uint16(0x0800)
	switch t.link {
	case 101:
		if len(p) > 0 && p[0]>>4 == 6 {
			ether = 0x86dd
		}
	case 1:
		if len(p) < 14 {
			t.skipped++
			return
		}
		ether = binary.BigEndian.Uint16(p[12:14])
		offset = 14
	case 113:
		if len(p) < 16 {
			t.skipped++
			return
		}
		ether = binary.BigEndian.Uint16(p[14:16])
		offset = 16
	case 276:
		if len(p) < 20 {
			t.skipped++
			return
		}
		ether = binary.BigEndian.Uint16(p[:2])
		offset = 20
	}
	for depth := 0; depth < 2 && (ether == 0x8100 || ether == 0x88a8); depth++ {
		if len(p) < offset+4 {
			t.skipped++
			return
		}
		ether = binary.BigEndian.Uint16(p[offset+2 : offset+4])
		offset += 4
	}
	k, ok := torchPacketKey(ether, p[offset:])
	if !ok {
		t.skipped++
		return
	}

	f := t.flows[k]
	if f == nil {
		if len(t.flows) >= maxTorchFlows {
			t.otherPackets++
			t.otherBytes += uint64(wire)
			return
		}
		protocol := torchIPProtocolNames[k.protocol]
		if k.family == 0x806 {
			protocol = "ARP"
		}
		f = &torchFlow{Source: k.source.String(), Destination: k.destination.String(), Protocol: protocol, SourcePort: k.sourcePort, DestinationPort: k.destinationPort}
		t.flows[k] = f
	}
	f.Packets++
	f.Bytes += uint64(wire)
}

// Caller holds the job mutex while selecting pointers; only value copies escape.
func (t *torchReader) snapshot(seconds float64, page ...int) map[string]any {
	start, end := 0, len(t.flows)
	if len(page) > 0 {
		start = page[0] * 100
		if start < 0 || start > end {
			start = end
		}
		end = min(start+100, end)
	}
	rows := make([]torchFlow, 0)
	if start < end {
		// A small prefix needs O(F log K) selection, not a full O(F log F) sort.
		// For deep pages, the simpler full sort avoids heap overhead.
		if end < len(t.flows)/4 {
			selected := make(torchFlowHeap, 0, end)
			for _, f := range t.flows {
				if len(selected) < end {
					heap.Push(&selected, f)
				} else if torchFlowBefore(f, selected[0]) {
					selected[0] = f
					heap.Fix(&selected, 0)
				}
			}
			sort.Slice(selected, func(i, j int) bool { return torchFlowBefore(selected[i], selected[j]) })
			rows = make([]torchFlow, 0, end-start)
			for _, f := range selected[start:] {
				rows = append(rows, *f)
			}
		} else {
			rows = make([]torchFlow, 0, len(t.flows))
			for _, f := range t.flows {
				rows = append(rows, *f)
			}
			sort.Slice(rows, func(i, j int) bool { return torchFlowBefore(&rows[i], &rows[j]) })
			rows = rows[start:end]
		}
	}
	if seconds > 0 {
		for i := range rows {
			rows[i].Bitrate = float64(rows[i].Bytes) * 8 / seconds
		}
	}
	result := map[string]any{"flows": rows, "total_flows": len(t.flows), "packets": t.packets, "skipped": t.skipped}
	if t.otherPackets > 0 {
		other := map[string]any{"packets": t.otherPackets, "bytes": t.otherBytes, "bitrate": 0.0}
		if seconds > 0 {
			other["bitrate"] = float64(t.otherBytes) * 8 / seconds
		}
		result["other"] = other
	}
	return result
}

func torchFlowBefore(a, b *torchFlow) bool {
	if a.Bytes != b.Bytes {
		return a.Bytes > b.Bytes
	}
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	if a.Destination != b.Destination {
		return a.Destination < b.Destination
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	if a.SourcePort != b.SourcePort {
		return a.SourcePort < b.SourcePort
	}
	return a.DestinationPort < b.DestinationPort
}

// The worst selected flow stays at the root so a better flow can replace it.
type torchFlowHeap []*torchFlow

func (h torchFlowHeap) Len() int           { return len(h) }
func (h torchFlowHeap) Less(i, j int) bool { return torchFlowBefore(h[j], h[i]) }
func (h torchFlowHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *torchFlowHeap) Push(v any)        { *h = append(*h, v.(*torchFlow)) }
func (h *torchFlowHeap) Pop() any          { old := *h; v := old[len(old)-1]; *h = old[:len(old)-1]; return v }

func torchPacketKey(ether uint16, p []byte) (torchKey, bool) {
	k := torchKey{family: ether}
	header := 0
	fragmented := false
	switch ether {
	case 0x0800:
		if len(p) < 20 || p[0]>>4 != 4 {
			return k, false
		}
		header = int(p[0]&15) * 4
		if header < 20 || len(p) < header {
			return k, false
		}
		k.source = netip.AddrFrom4([4]byte(p[12:16]))
		k.destination = netip.AddrFrom4([4]byte(p[16:20]))
		k.protocol = p[9]
		fragmented = binary.BigEndian.Uint16(p[6:8])&0x1fff != 0
	case 0x86dd:
		if len(p) < 40 || p[0]>>4 != 6 {
			return k, false
		}
		k.source = netip.AddrFrom16([16]byte(p[8:24]))
		k.destination = netip.AddrFrom16([16]byte(p[24:40]))
		k.protocol = p[6]
		header = 40
		for {
			size := 0
			switch k.protocol {
			case 0, 43, 60:
				if len(p) < header+2 {
					return k, false
				}
				size = (int(p[header+1]) + 1) * 8
			case 51:
				if len(p) < header+2 {
					return k, false
				}
				size = (int(p[header+1]) + 2) * 4
			case 44:
				size = 8
				if len(p) < header+size {
					return k, false
				}
				fragmented = binary.BigEndian.Uint16(p[header+2:header+4])&0xfff8 != 0
			default:
				size = 0
			}
			if size == 0 {
				break
			}
			if len(p) < header+size {
				return k, false
			}
			k.protocol = p[header]
			header += size
			if fragmented {
				break
			}
		}
	case 0x0806:
		if len(p) < 28 || p[4] != 6 || p[5] != 4 || binary.BigEndian.Uint16(p[2:4]) != 0x800 {
			return k, false
		}
		k.source = netip.AddrFrom4([4]byte(p[14:18]))
		k.destination = netip.AddrFrom4([4]byte(p[24:28]))
		return k, true
	default:
		return k, false
	}
	if !fragmented && (k.protocol == 6 || k.protocol == 17) && len(p) >= header+4 {
		k.sourcePort = binary.BigEndian.Uint16(p[header : header+2])
		k.destinationPort = binary.BigEndian.Uint16(p[header+2 : header+4])
	}
	return k, true
}
