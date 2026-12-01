package api

import (
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"testing"
)

func originalTorchSnapshot(t *torchReader, seconds float64, page ...int) map[string]any {
	rows := make([]torchFlow, 0, len(t.flows))
	for _, f := range t.flows {
		row := *f
		if seconds > 0 {
			row.Bitrate = float64(row.Bytes) * 8 / seconds
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Bytes != rows[j].Bytes {
			return rows[i].Bytes > rows[j].Bytes
		}
		if rows[i].Source != rows[j].Source {
			return rows[i].Source < rows[j].Source
		}
		if rows[i].Destination != rows[j].Destination {
			return rows[i].Destination < rows[j].Destination
		}
		if rows[i].Protocol != rows[j].Protocol {
			return rows[i].Protocol < rows[j].Protocol
		}
		if rows[i].SourcePort != rows[j].SourcePort {
			return rows[i].SourcePort < rows[j].SourcePort
		}
		return rows[i].DestinationPort < rows[j].DestinationPort
	})
	if len(page) > 0 {
		start := page[0] * 100
		if start < 0 || start > len(rows) {
			start = len(rows)
		}
		rows = rows[start:min(start+100, len(rows))]
	}
	return map[string]any{"flows": rows, "total_flows": len(t.flows), "packets": t.packets, "skipped": t.skipped}
}

func snapshotFixture(n int) *torchReader {
	t := newTorchReader()
	for i := 0; i < n; i++ {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		t.flows[torchKey{source: a}] = &torchFlow{Source: a.String(), Destination: "192.0.2.1", Protocol: "UDP", SourcePort: uint16(i), Bytes: uint64((i * 7919) % 97)}
	}
	return t
}

func TestTorchDistinctIPProtocolsAcrossPages(t *testing.T) {
	r := newTorchReader()
	r.link = 101
	packet := make([]byte, 20)
	packet[0] = 0x45
	for source := byte(1); source <= 2; source++ {
		packet[15] = source
		for protocol := 0; protocol < 256; protocol++ {
			packet[9] = byte(protocol)
			r.packet(packet, 60)
			r.packet(packet, 60)
		}
	}
	full := r.snapshot(2)["flows"].([]torchFlow)
	if len(full) != 512 {
		t.Fatalf("got %d flows", len(full))
	}
	seen := make(map[string]bool)
	for _, row := range full[:256] {
		if seen[row.Protocol] || row.Packets != 2 || row.Bytes != 120 || row.Bitrate != 480 {
			t.Fatalf("duplicate label or incorrect counters: %+v", row)
		}
		seen[row.Protocol] = true
	}
	for _, name := range []string{"TCP", "UDP", "ICMP", "ICMPv6", "ESP", "GRE", "OSPF", "SCTP", "IP 253"} {
		if !seen[name] {
			t.Errorf("missing protocol %q", name)
		}
	}
	for i := 0; i < 3; i++ {
		for start := 0; start < len(full); start += 100 {
			page := r.snapshot(2, start/100)["flows"].([]torchFlow)
			if !reflect.DeepEqual(page, full[start:min(start+100, len(full))]) {
				t.Fatalf("page %d differs from full snapshot", start/100)
			}
		}
	}
}

func TestTorchSnapshotPagesEquivalent(t *testing.T) {
	for _, n := range []int{0, 1, 25, 100, 401, 1000, 10000} {
		r := snapshotFixture(n)
		i := 0
		for _, f := range r.flows {
			f.Source = fmt.Sprintf("source-%d", i%3)
			f.Destination = fmt.Sprintf("dest-%d", i%5)
			f.Protocol = []string{"TCP", "UDP", "IP"}[i%3]
			f.SourcePort = uint16(i)
			f.DestinationPort = uint16(i % 11)
			i++
		}
		for _, seconds := range []float64{-1, 0, 2, 60} {
			for p := -1; p <= n/100+1; p++ {
				if !reflect.DeepEqual(originalTorchSnapshot(r, seconds, p), r.snapshot(seconds, p)) {
					t.Fatalf("n=%d page=%d seconds=%v", n, p, seconds)
				}
			}
			if !reflect.DeepEqual(originalTorchSnapshot(r, seconds), r.snapshot(seconds)) {
				t.Fatal("full snapshot")
			}
		}
		for _, p := range []int{int(^uint(0) >> 1), int(^uint(0)>>1)/100 + 1} {
			if !reflect.DeepEqual(originalTorchSnapshot(r, 2, p), r.snapshot(2, p)) {
				t.Fatal("overflow page changed")
			}
		}
		previous := r.snapshot(2, 0)
		saved := append([]torchFlow{}, previous["flows"].([]torchFlow)...)
		for _, f := range r.flows {
			f.Bytes += 500
			f.Packets++
		}
		if !reflect.DeepEqual(saved, previous["flows"]) {
			t.Fatal("response aliases live flow")
		}
		if !reflect.DeepEqual(originalTorchSnapshot(r, 2, 0), r.snapshot(2, 0)) {
			t.Fatal("stale counts")
		}
	}
}

func TestTorchSnapshotConcurrentCapture(t *testing.T) {
	j := &diagnosticJob{torch: newTorchReader()}
	w := &capturePacketWriter{job: j}
	data := pcapFixture(1, 1000)
	if _, err := w.Write(data[:24]); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		for i := 0; i < 100; i++ {
			if _, err := w.Write(data[24:]); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	for i := 0; i < 100; i++ {
		j.mu.Lock()
		got := j.torch.snapshot(2, i%10)
		want := originalTorchSnapshot(j.torch, 2, i%10)
		j.mu.Unlock()
		if !reflect.DeepEqual(want, got) {
			t.Fatal("inconsistent snapshot")
		}
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if j.torch.packets != 100000 || len(j.torch.flows) != 1000 {
		t.Fatalf("lost counts: %d/%d", j.torch.packets, len(j.torch.flows))
	}
}

var torchSnapshotBenchmarkSink map[string]any

func BenchmarkTorchSnapshotComparison(b *testing.B) {
	for _, n := range []int{100, 10000, 100000} {
		r := snapshotFixture(n)
		pages := []int{0}
		if n >= 1000 {
			pages = append(pages, n/1000, n/400-2, n/200)
		}
		for _, page := range pages {
			for _, old := range []bool{true, false} {
				b.Run(fmt.Sprintf("flows%d/page%d/old%v", n, page, old), func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						if old {
							torchSnapshotBenchmarkSink = originalTorchSnapshot(r, 60, page)
						} else {
							torchSnapshotBenchmarkSink = r.snapshot(60, page)
						}
					}
				})
			}
		}
	}
}

func TestTorchFlowTableIsBounded(t *testing.T) {
	r := newTorchReader()
	r.link = 101
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, 6
	send := func(i int) {
		packet[12], packet[13], packet[14] = byte(i>>16), byte(i>>8), byte(i)
		r.packet(packet, 60)
	}
	for i := 0; i < maxTorchFlows; i++ {
		send(i)
	}
	if _, present := r.snapshot(1, 0)["other"]; present {
		t.Fatal("rest row shown before the limit")
	}
	for i := 0; i < 3*maxTorchFlows; i++ {
		send(maxTorchFlows + i)
	}
	send(0)
	got := r.snapshot(2, 0)
	want := map[string]any{"packets": uint64(3 * maxTorchFlows), "bytes": uint64(180 * maxTorchFlows), "bitrate": 720.0 * maxTorchFlows}
	if !reflect.DeepEqual(got["other"], want) || got["total_flows"] != maxTorchFlows || got["packets"] != uint64(4*maxTorchFlows+1) {
		t.Fatalf("other=%v flows=%v packets=%v", got["other"], got["total_flows"], got["packets"])
	}
	if top := got["flows"].([]torchFlow)[0]; top.Packets != 2 {
		t.Fatalf("known flow stopped counting: %+v", top)
	}
}

func BenchmarkTorchNewFlows(b *testing.B) {
	r := newTorchReader()
	r.link = 101
	packet := make([]byte, 28)
	packet[0], packet[9] = 0x45, 6
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		packet[12], packet[13], packet[14] = byte(i>>16), byte(i>>8), byte(i)
		r.packet(packet, 60)
	}
}
