package policydns

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/netos-router/netos/internal/geodata/geodatatest"
)

func init() { upstreamTimeout = 300 * time.Millisecond }

func TestIndexFollowsGeositeMatchKinds(t *testing.T) {
	geodatatest.Install(t, map[string][]string{
		"video": {"youtube.com", "full:youtu.be", "keyword:ytimg", `regexp:^r\d+\.googlevideo\.com$`, `regexp:(`},
		"cdn":   {"googlevideo.com"},
	}, nil)
	ix, warnings, err := Build(Config{Policies: []Policy{
		{Set: "video", Sites: []string{"video"}, Domains: []string{"Example.ORG."}},
		{Set: "cdn", Sites: []string{"cdn"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 1 {
		t.Fatalf("invalid expression not reported: %v", warnings)
	}
	for name, want := range map[string][]string{
		"youtube.com.":          {"video"},
		"WWW.YouTube.com":       {"video"},
		"youtu.be":              {"video"},
		"www.youtu.be":          nil, // full: is the exact name only
		"i.ytimg.com":           {"video"},
		"r7.googlevideo.com":    {"video", "cdn"},
		"rr7.googlevideo.com":   {"cdn"},
		"cdn.example.org":       {"video"},
		"notyoutube.com":        nil,
		"youtube.com.evil.test": nil,
	} {
		got := ix.Sets(name)
		if len(got) == 0 {
			got = nil
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("Sets(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestIndexSplitPicksLongestRule(t *testing.T) {
	ix, _, err := Build(Config{Split: []Split{
		{Domain: "corp.example", Upstreams: []string{"10.0.0.53:53"}},
		{Domain: "lab.corp.example", Upstreams: []string{"10.0.1.53:53"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	fallback := []string{"1.1.1.1:53"}
	for name, want := range map[string]string{"a.lab.corp.example.": "10.0.1.53:53", "corp.example": "10.0.0.53:53", "example.com": "1.1.1.1:53", "xcorp.example": "1.1.1.1:53"} {
		if got := ix.Upstreams(name, fallback); got[0] != want {
			t.Errorf("Upstreams(%q) = %v, want %s", name, got, want)
		}
	}
}

type recordingAdder struct {
	mu    sync.Mutex
	added []string
}

func (r *recordingAdder) Add(set string, ip netip.Addr, timeout uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.added = append(r.added, set+" "+ip.String())
	return nil
}

// fakeResolver answers every A query with 192.0.2.10 behind a CNAME, over UDP
// and TCP on one port.
func fakeResolver(t testing.TB) string {
	t.Helper()
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := udp.LocalAddr().String()
	tcp, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	answer := func(query []byte) []byte {
		var p dnsmessage.Parser
		h, _ := p.Start(query)
		q, _ := p.Question()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true})
		_ = b.StartQuestions()
		_ = b.Question(q)
		_ = b.StartAnswers()
		target := dnsmessage.MustNewName("edge.cdn.test.")
		_ = b.CNAMEResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.CNAMEResource{CNAME: target})
		_ = b.AResource(dnsmessage.ResourceHeader{Name: target, Class: dnsmessage.ClassINET, TTL: 60}, dnsmessage.AResource{A: [4]byte{192, 0, 2, 10}})
		msg, _ := b.Finish()
		return msg
	}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = udp.WriteTo(answer(buf[:n]), from)
		}
	}()
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			if q, err := readTCP(conn); err == nil {
				_ = writeTCP(conn, answer(q))
			}
			conn.Close()
		}
	}()
	return addr
}

func query(t testing.TB, name string, id uint16) []byte {
	t.Helper()
	b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: id, RecursionDesired: true})
	_ = b.StartQuestions()
	_ = b.Question(dnsmessage.Question{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET})
	msg, err := b.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestServerFillsSetsBeforeReplyingOverUDPAndTCP(t *testing.T) {
	resolver := fakeResolver(t)
	ix, _, err := Build(Config{Policies: []Policy{{Set: "netos-p4-a", Domains: []string{"youtube.com"}}}})
	if err != nil {
		t.Fatal(err)
	}
	adder := &recordingAdder{}
	s := NewServer(Config{Upstreams: []string{"127.0.0.1:1", resolver}, Timeout: 300}, ix, adder)
	for _, tcp := range []bool{false, true} {
		adder.added = nil
		reply := s.Handle(query(t, "www.youtube.com.", 7), tcp)
		if got := answerIPv4(reply); len(got) != 1 || got[0].String() != "192.0.2.10" {
			t.Fatalf("tcp=%v reply addresses %v", tcp, got)
		}
		// Handle returns only after the addresses are in the set.
		if !reflect.DeepEqual(adder.added, []string{"netos-p4-a 192.0.2.10"}) {
			t.Fatalf("tcp=%v added %v", tcp, adder.added)
		}
	}
	adder.added = nil
	s.Handle(query(t, "example.org.", 8), false)
	if len(adder.added) != 0 {
		t.Fatalf("unrelated name filled a set: %v", adder.added)
	}
}

func TestServerAnswersServfailWhenResolversFail(t *testing.T) {
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{"127.0.0.1:1"}}, ix, &recordingAdder{})
	var p dnsmessage.Parser
	h, err := p.Start(s.Handle(query(t, "example.org.", 9), false))
	if err != nil || h.RCode != dnsmessage.RCodeServerFailure || h.ID != 9 {
		t.Fatalf("header %+v, %v", h, err)
	}
	if s.Handle([]byte{1, 2, 3}, false) != nil {
		t.Fatal("garbage got a reply")
	}
}

func TestServeOverSockets(t *testing.T) {
	resolver := fakeResolver(t)
	probe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := probe.LocalAddr().String()
	probe.Close()
	ix, _, _ := Build(Config{Policies: []Policy{{Set: "s", Domains: []string{"youtube.com"}}}})
	adder := &recordingAdder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- NewServer(Config{Listen: listen, Upstreams: []string{resolver}, Timeout: 300}, ix, adder).Serve(ctx)
	}()
	var reply []byte
	for i := 0; i < 50 && reply == nil; i++ {
		conn, err := net.Dial("udp", listen)
		if err == nil {
			_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = conn.Write(query(t, "youtube.com.", 11))
			buf := make([]byte, 512)
			if n, err := conn.Read(buf); err == nil {
				reply = buf[:n]
			}
			conn.Close()
		}
	}
	if got := answerIPv4(reply); len(got) != 1 {
		t.Fatalf("no answer through the socket: %v", reply)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve after cancel: %v", err)
	}
}
