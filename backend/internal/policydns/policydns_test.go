package policydns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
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

func (r *recordingAdder) Flush(set string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.added = slices.DeleteFunc(r.added, func(entry string) bool { return strings.HasPrefix(entry, set+" ") })
	return nil
}

func (r *recordingAdder) Add(set string, ip netip.Addr, timeout uint32) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.added = append(r.added, set+" "+ip.String())
	return nil
}

// take returns and clears the record; tests that serve over sockets need the
// lock, since the race detector does not see ordering through the network.
func (r *recordingAdder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	added := r.added
	r.added = nil
	return added
}

// fakeResolver answers every A query with 192.0.2.10 behind a CNAME, over UDP
// and TCP on one port.
func fakeResolver(t testing.TB) string {
	return testResolver(t, func() dnsmessage.RCode { return dnsmessage.RCodeSuccess })
}

// listenBoth opens UDP and TCP on one free port. The kernel picks a port free
// for UDP only; TCP may already use it, so another one is tried.
func listenBoth(t testing.TB) (net.PacketConn, net.Listener) {
	t.Helper()
	var err error
	for range 10 {
		var udp net.PacketConn
		if udp, err = net.ListenPacket("udp", "127.0.0.1:0"); err != nil {
			break
		}
		var tcp net.Listener
		if tcp, err = net.Listen("tcp", udp.LocalAddr().String()); err == nil {
			return udp, tcp
		}
		udp.Close()
	}
	t.Fatal(err)
	return nil, nil
}

func testResolver(t testing.TB, responseCode func() dnsmessage.RCode) string {
	t.Helper()
	udp, tcp := listenBoth(t)
	addr := udp.LocalAddr().String()
	t.Cleanup(func() { udp.Close(); tcp.Close() })
	answer := func(query []byte) []byte {
		var p dnsmessage.Parser
		h, _ := p.Start(query)
		q, _ := p.Question()
		code := responseCode()
		b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, RecursionAvailable: true, RCode: code})
		_ = b.StartQuestions()
		_ = b.Question(q)
		if code != dnsmessage.RCodeSuccess {
			msg, _ := b.Finish()
			return msg
		}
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

func TestResolverFailoverRespectsNegativeAnswersAndSplit(t *testing.T) {
	healthy := fakeResolver(t)
	failed := testResolver(t, func() dnsmessage.RCode { return dnsmessage.RCodeServerFailure })
	missing := testResolver(t, func() dnsmessage.RCode { return dnsmessage.RCodeNameError })
	for _, tc := range []struct {
		upstreams []string
		want      dnsmessage.RCode
	}{
		{[]string{failed, healthy}, dnsmessage.RCodeSuccess},
		// Upstreams race: SERVFAIL loses to any answer, none answers first.
		{[]string{failed, missing}, dnsmessage.RCodeNameError},
		{[]string{failed}, dnsmessage.RCodeServerFailure},
		{[]string{failed, failed}, dnsmessage.RCodeServerFailure},
	} {
		cfg := Config{Upstreams: []string{healthy}, Split: []Split{{Domain: "test", Upstreams: tc.upstreams}}}
		ix, _, err := Build(cfg)
		if err != nil {
			t.Fatal(err)
		}
		server := NewServer(cfg, ix, &recordingAdder{})
		for _, tcp := range []bool{false, true} {
			var parser dnsmessage.Parser
			h, err := parser.Start(server.Handle(query(t, "split.test.", 123), tcp))
			if err != nil || h.ID != 123 || h.RCode != tc.want {
				t.Fatalf("tcp=%v got %+v (%v), want %v", tcp, h, err, tc.want)
			}
		}
	}
}

// silentResolver takes UDP queries and never answers, like an unreachable host.
func silentResolver(t testing.TB) string {
	addr, _ := countingSilentResolver(t)
	return addr
}

func countingSilentResolver(t testing.TB) (string, *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	var n atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return
			}
			n.Add(1)
		}
	}()
	return conn.LocalAddr().String(), &n
}

func TestRefusedDoesNotBeatAnAnswer(t *testing.T) {
	slow, _ := countingResolver(t, 30*time.Millisecond)
	refused := testResolver(t, func() dnsmessage.RCode { return dnsmessage.RCodeRefused })
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{slow, refused}}, ix, &recordingAdder{})
	for i := range 10 {
		handleOK(t, s, i)
	}
}

func TestConcurrentQueriesShareOneRace(t *testing.T) {
	silent, silentN := countingSilentResolver(t)
	healthy, _ := countingResolver(t, 0)
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{silent, healthy}}, ix, &recordingAdder{})
	base := runtime.NumGoroutine()
	var wg sync.WaitGroup
	start := time.Now()
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var parser dnsmessage.Parser
			if h, err := parser.Start(s.Handle(query(t, fmt.Sprintf("c%d.example.org.", i), uint16(i)), false)); err != nil || h.RCode != dnsmessage.RCodeSuccess {
				t.Errorf("query %d: %+v %v", i, h, err)
			}
		}()
	}
	wg.Wait()
	if took := time.Since(start); took >= upstreamTimeout/2 {
		t.Fatalf("32 queries took %v: they waited for the silent upstream", took)
	}
	if got := silentN.Load(); got > 1 {
		t.Fatalf("silent upstream got %d queries, want one race", got)
	}
	// Losers are cancelled when the race is won, not left to time out.
	for deadline := time.Now().Add(upstreamTimeout / 3); runtime.NumGoroutine() > base && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > base {
		t.Fatalf("%d goroutines still wait after the answers, want %d", got, base)
	}
}

// countingResolver answers after delay and counts the queries it got.
func countingResolver(t testing.TB, delay time.Duration) (string, *atomic.Int32) {
	var n atomic.Int32
	return testResolver(t, func() dnsmessage.RCode {
		n.Add(1)
		time.Sleep(delay)
		return dnsmessage.RCodeSuccess
	}), &n
}

func handleOK(t *testing.T, s *Server, i int) time.Duration {
	t.Helper()
	start := time.Now()
	var parser dnsmessage.Parser
	h, err := parser.Start(s.Handle(query(t, fmt.Sprintf("q%d.example.org.", i), uint16(i)), false))
	if err != nil || h.RCode != dnsmessage.RCodeSuccess {
		t.Fatalf("query %d: %+v %v", i, h, err)
	}
	return time.Since(start)
}

func TestDeadFirstUpstreamDoesNotDelayQueries(t *testing.T) {
	healthy, _ := countingResolver(t, 0)
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{silentResolver(t), healthy}}, ix, &recordingAdder{})
	for i := range 5 {
		if took := handleOK(t, s, i); took >= upstreamTimeout/2 {
			t.Fatalf("query %d waited %v for the dead first upstream", i, took)
		}
	}
}

func TestFasterUpstreamWinsAndIsRecheckedPeriodically(t *testing.T) {
	slow, slowN := countingResolver(t, 50*time.Millisecond)
	fast, fastN := countingResolver(t, 0)
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{slow, fast}}, ix, &recordingAdder{})
	for i := range raceEvery + 2 {
		handleOK(t, s, i)
	}
	// The slow one is asked only in the two races (a lost race may be
	// cancelled before its query leaves); the second race reset the count.
	time.Sleep(100 * time.Millisecond)
	if got := slowN.Load(); got > 2 {
		t.Fatalf("slow first upstream asked %d times, want only in races", got)
	}
	if got := fastN.Load(); got != raceEvery+2 {
		t.Fatalf("fast upstream asked %d times, want %d", got, raceEvery+2)
	}
	s.pickMu.Lock()
	uses := s.uses
	s.pickMu.Unlock()
	if uses != 0 {
		t.Fatalf("no race after %d queries: uses=%d", raceEvery+1, uses)
	}
}

func TestReloadForgetsPreferredUpstream(t *testing.T) {
	healthy, _ := countingResolver(t, 0)
	cfg := Config{Upstreams: []string{silentResolver(t), healthy}}
	ix, _, _ := Build(cfg)
	s := NewServer(cfg, ix, &recordingAdder{})
	handleOK(t, s, 0)
	if err := s.replace(&state{cfg: cfg, index: ix}, &recordingAdder{}); err != nil {
		t.Fatal(err)
	}
	if preferred, _, claimed := s.pick(s.state.Load(), cfg.Upstreams); preferred != "" || !claimed {
		t.Fatalf("kept %q across a reload", preferred)
	}
}

func TestRaceFromBeforeReloadDoesNotPickUpstream(t *testing.T) {
	var once sync.Once
	started, release := make(chan struct{}), make(chan struct{})
	kept := testResolver(t, func() dnsmessage.RCode {
		once.Do(func() { close(started) })
		<-release
		time.Sleep(30 * time.Millisecond) // slower than fast from now on
		return dnsmessage.RCodeSuccess
	})
	fast, _ := countingResolver(t, 0)
	old := Config{Upstreams: []string{kept, silentResolver(t)}}
	ix, _, _ := Build(old)
	s := NewServer(old, ix, &recordingAdder{})
	done := make(chan struct{})
	go func() { defer close(done); s.Handle(query(t, "a.example.org.", 1), false) }()
	<-started
	next := Config{Upstreams: []string{kept, fast}}
	if err := s.replace(&state{cfg: next, index: ix}, &recordingAdder{}); err != nil {
		t.Fatal(err)
	}
	close(release)
	<-done // the late answer is dropped and the query retried with next
	s.pickMu.Lock()
	best := s.best
	s.pickMu.Unlock()
	if best != fast {
		t.Fatalf("picked %q, not the faster new upstream: a race begun before the reload set it", best)
	}
}

func TestFallbackFromBeforeReloadDoesNotPickUpstream(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	preferred := testResolver(t, func() dnsmessage.RCode {
		switch calls.Add(1) {
		case 1:
			return dnsmessage.RCodeSuccess // wins the first race
		case 2:
			close(started)
			<-release
		}
		return dnsmessage.RCodeRefused
	})
	backup, _ := countingResolver(t, 20*time.Millisecond)
	fast, _ := countingResolver(t, 0)
	old := Config{Upstreams: []string{preferred, backup}}
	ix, _, _ := Build(old)
	s := NewServer(old, ix, &recordingAdder{})
	handleOK(t, s, 0)
	done := make(chan struct{})
	go func() { defer close(done); s.Handle(query(t, "a.example.org.", 1), false) }()
	<-started
	next := Config{Upstreams: []string{preferred, backup, fast}}
	if err := s.replace(&state{cfg: next, index: ix}, &recordingAdder{}); err != nil {
		t.Fatal(err)
	}
	close(release) // REFUSED now: the fallback over the old list runs after the reload
	<-done
	s.pickMu.Lock()
	best := s.best
	s.pickMu.Unlock()
	if best != fast {
		t.Fatalf("picked %q, not the faster new upstream %q: the old list's fallback set it", best, fast)
	}
}

// A query that read the state just before a reload reaches pick after it.
func TestQueryRacingReloadDoesNotRegisterOldRace(t *testing.T) {
	dead, deadN := countingSilentResolver(t)
	old := Config{Upstreams: []string{dead, silentResolver(t)}}
	ix, _, _ := Build(old)
	s := NewServer(old, ix, &recordingAdder{})
	stale := s.state.Load()
	first, _ := countingResolver(t, 0)
	second, _ := countingResolver(t, 0)
	if err := s.replace(&state{cfg: Config{Upstreams: []string{first, second}}, index: ix}, &recordingAdder{}); err != nil {
		t.Fatal(err)
	}
	go s.forward(stale, query(t, "a.example.org.", 1), 1, old.Upstreams, false)
	for deadline := time.Now().Add(upstreamTimeout / 2); deadN.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("stale race did not start")
		}
		time.Sleep(time.Millisecond)
	}
	if took := handleOK(t, s, 2); took >= upstreamTimeout/2 {
		t.Fatalf("query waited %v for a race over the replaced upstreams", took)
	}
}

func TestQueryAfterReloadDoesNotWaitForOldRace(t *testing.T) {
	dead, deadN := countingSilentResolver(t)
	old := Config{Upstreams: []string{dead, silentResolver(t)}}
	ix, _, _ := Build(old)
	s := NewServer(old, ix, &recordingAdder{})
	go s.Handle(query(t, "a.example.org.", 1), false)
	for deadline := time.Now().Add(upstreamTimeout / 2); deadN.Load() == 0; {
		if time.Now().After(deadline) {
			t.Fatal("old race did not start")
		}
		time.Sleep(time.Millisecond)
	}
	first, _ := countingResolver(t, 0)
	second, _ := countingResolver(t, 0)
	if err := s.replace(&state{cfg: Config{Upstreams: []string{first, second}}, index: ix}, &recordingAdder{}); err != nil {
		t.Fatal(err)
	}
	if took := handleOK(t, s, 2); took >= upstreamTimeout/2 {
		t.Fatalf("query after the reload waited %v for the old race", took)
	}
}

func TestAllUpstreamsDeadFailWithinOneTimeout(t *testing.T) {
	first, firstN := countingSilentResolver(t)
	second, secondN := countingSilentResolver(t)
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{first, second}}, ix, &recordingAdder{})
	var wg sync.WaitGroup
	start := time.Now()
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var parser dnsmessage.Parser
			if h, err := parser.Start(s.Handle(query(t, fmt.Sprintf("d%d.example.org.", i), uint16(i)), false)); err != nil || h.RCode != dnsmessage.RCodeServerFailure {
				t.Errorf("query %d: %+v %v", i, h, err)
			}
		}()
	}
	wg.Wait()
	if took := time.Since(start); took >= upstreamTimeout*3/2 {
		t.Fatalf("32 queries took %v with every upstream dead, want one timeout", took)
	}
	if got := firstN.Load() + secondN.Load(); got > 2 {
		t.Fatalf("dead upstreams got %d queries, want one race", got)
	}
}

func TestPreferredUpstreamFailureSwitchesToAnother(t *testing.T) {
	var down atomic.Bool
	first := testResolver(t, func() dnsmessage.RCode {
		if down.Load() {
			return dnsmessage.RCodeServerFailure
		}
		return dnsmessage.RCodeSuccess
	})
	second, secondN := countingResolver(t, 20*time.Millisecond)
	ix, _, _ := Build(Config{})
	s := NewServer(Config{Upstreams: []string{first, second}}, ix, &recordingAdder{})
	handleOK(t, s, 0) // first answers faster and becomes preferred
	// The race query to second arrives asynchronously, or not at all when the
	// lost race was cancelled before sending; let it settle before counting.
	for deadline := time.Now().Add(100 * time.Millisecond); secondN.Load() == 0 && time.Now().Before(deadline); {
		time.Sleep(5 * time.Millisecond)
	}
	before := secondN.Load()
	handleOK(t, s, 1)
	if secondN.Load() != before {
		t.Fatal("second upstream asked while the preferred one answered")
	}
	down.Store(true)
	handleOK(t, s, 2) // SERVFAIL from the preferred one: the other answers
	down.Store(false)
	before = secondN.Load()
	handleOK(t, s, 3)
	if secondN.Load() != before+1 {
		t.Fatal("did not keep the upstream that answered after the failure")
	}
}

func TestReloadDropsLateAnswerAndRetriesThroughNewSplit(t *testing.T) {
	started, release := make(chan struct{}), make(chan struct{})
	slow := testResolver(t, func() dnsmessage.RCode {
		close(started)
		<-release
		return dnsmessage.RCodeSuccess
	})
	old := Config{Upstreams: []string{slow}, Policies: []Policy{{Set: "p", Domains: []string{"old.test"}}}}
	index, _, err := Build(old)
	if err != nil {
		t.Fatal(err)
	}
	sets := &recordingAdder{added: []string{"p 192.0.2.1", "other 192.0.2.2"}}
	s := NewServer(old, index, sets)
	q := query(t, "old.test.", 42)
	result := make(chan []byte, 1)
	go func() { result <- s.Handle(q, false) }()
	<-started
	newResolver := testResolver(t, func() dnsmessage.RCode { return dnsmessage.RCodeNameError })
	next := Config{Split: []Split{{Domain: "old.test", Upstreams: []string{newResolver}}}, Policies: []Policy{{Set: "p", Domains: []string{"new.test"}}}}
	nextIndex, _, err := Build(next)
	if err != nil {
		t.Fatal(err)
	}
	err = s.replace(&state{cfg: next, index: nextIndex}, sets)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	var parser dnsmessage.Parser
	h, err := parser.Start(<-result)
	if err != nil || h.RCode != dnsmessage.RCodeNameError || !slices.Equal(sets.added, []string{"other 192.0.2.2"}) {
		t.Fatalf("reply=%+v err=%v sets=%v", h, err, sets.added)
	}
}

type unavailableFlush struct{ recordingAdder }

func (*unavailableFlush) Flush(string) error { return errors.New("set unavailable") }

func TestReloadKeepsServingOldIndexOnFlushFailure(t *testing.T) {
	old := Config{Data: "v1", Policies: []Policy{{Set: "p", Sites: []string{"video"}}}}
	next := old
	next.Data = "v2"
	sets := &unavailableFlush{}
	s := NewServer(old, nil, sets)
	previous := s.state.Load()
	if err := s.replace(&state{cfg: next}, sets); err == nil || s.state.Load() != previous {
		t.Fatal("accepted new geodata without clearing the reused set")
	}
	if err := s.replace(&state{cfg: old}, sets); err != nil {
		t.Fatalf("unchanged geodata required a flush: %v", err)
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
	udp, tcp := listenBoth(t)
	listen := udp.LocalAddr().String()
	udp.Close()
	tcp.Close()
	ix, _, _ := Build(Config{Policies: []Policy{{Set: "s", Domains: []string{"youtube.com"}}}})
	adder := &recordingAdder{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	listening := make(chan struct{})
	go func() {
		done <- NewServer(Config{Listen: listen, Upstreams: []string{resolver}, Timeout: 300}, ix, adder).Serve(ctx, func() { close(listening) })
	}()
	select {
	case <-listening:
	case err := <-done:
		t.Fatalf("Serve before listening: %v", err)
	}
	reply, err := exchange(context.Background(), query(t, "youtube.com.", 11), listen, false)
	if err != nil {
		t.Fatal(err)
	}
	if got := answerIPv4(reply); len(got) != 1 {
		t.Fatalf("no answer through the socket: %v", reply)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Serve after cancel: %v", err)
	}
}

type failingAdder struct{}

func (failingAdder) Add(string, netip.Addr, uint32) error { return errors.New("no such set") }

func TestServerWithholdsAnswerWhenSetCannotBeFilled(t *testing.T) {
	resolver := fakeResolver(t)
	ix, _, _ := Build(Config{Policies: []Policy{{Set: "s", Domains: []string{"youtube.com"}}}})
	s := NewServer(Config{Upstreams: []string{resolver}, Timeout: 300}, ix, failingAdder{})
	var p dnsmessage.Parser
	h, err := p.Start(s.Handle(query(t, "youtube.com.", 5), false))
	if err != nil || h.RCode != dnsmessage.RCodeServerFailure {
		t.Fatalf("address returned although the set was not filled: %+v %v", h, err)
	}
	// Names no policy covers do not depend on ipset.
	if got := answerIPv4(s.Handle(query(t, "example.org.", 6), false)); len(got) != 1 {
		t.Fatalf("unrelated name withheld: %v", got)
	}
}

func TestRunReloadsInPlaceAndReportsLoadedConfig(t *testing.T) {
	resolver := fakeResolver(t)
	dir := t.TempDir()
	StatusPath = filepath.Join(dir, "loaded")
	udp, tcp := listenBoth(t)
	listen := udp.LocalAddr().String()
	udp.Close()
	tcp.Close()
	path := filepath.Join(dir, "policy-dns.json")
	write := func(domains ...string) []byte {
		data, _ := json.Marshal(Config{Listen: listen, Upstreams: []string{resolver}, Timeout: 300, Policies: []Policy{{Set: "s", Domains: domains}}})
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return data
	}
	waitStatus := func(want string) {
		t.Helper()
		for i := 0; i < 200; i++ {
			if data, _ := os.ReadFile(StatusPath); strings.TrimSpace(string(data)) == want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("status never reported %s", want)
	}
	ask := func(name string) []netip.Addr {
		conn, err := net.Dial("udp", listen)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		_, _ = conn.Write(query(t, name, 3))
		buf := make([]byte, 512)
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		return answerIPv4(buf[:n])
	}
	adder := &recordingAdder{}
	reload := make(chan os.Signal, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	first := write("youtube.com")
	go func() { done <- Run(ctx, path, adder, reload) }()
	waitStatus(ConfigHash(first))

	second := write("example.org")
	reload <- syscall.SIGHUP
	waitStatus(ConfigHash(second))
	adder.take()
	ask("example.org.")
	if got := adder.take(); !reflect.DeepEqual(got, []string{"s 192.0.2.10"}) {
		t.Fatalf("reloaded policy not applied: %v", got)
	}

	// A broken config keeps the previous one serving and is not reported.
	if err := os.WriteFile(path, []byte("{broken"), 0o644); err != nil {
		t.Fatal(err)
	}
	reload <- syscall.SIGHUP
	time.Sleep(100 * time.Millisecond)
	waitStatus(ConfigHash(second))
	adder.take()
	ask("example.org.")
	if got := adder.take(); len(got) != 1 {
		t.Fatalf("previous config dropped after a failed reload: %v", got)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestRegexpPrefilterKeepsMatches(t *testing.T) {
	patterns := []string{
		`^r+[0-9]+(---|\.)sn-(2x3|ni5|j5o)\w{5}\.googlevideo\.com$`,
		`(^|\.)13mei[5-7]\.buzz$`,
		`(^|\.)91porn\.(best|com|cool)$`,
		`(^|\.)apiproxy-device-prod-nlb-.+\.amazonaws\.com$`,
		`(?i)(^|\.)TRACKER[0-9]+\.example$`,
		`^(a|b)[0-9]$`, // no top-level literal: always tested
		`Upper\.case$`, // cannot match a lowercase name either way
	}
	var rules []string
	for _, p := range patterns {
		rules = append(rules, "regexp:"+p)
	}
	geodatatest.Install(t, map[string][]string{"mix": rules}, nil)
	ix, warnings, err := Build(Config{Policies: []Policy{{Set: "s", Sites: []string{"mix"}}}})
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	names := []string{
		"r7---sn-2x3abcde.googlevideo.com", "rr12.sn-ni5qwert.googlevideo.com", "r7---sn-zzzabcde.googlevideo.com",
		"13mei6.buzz", "x.13mei7.buzz", "13mei8.buzz", "91porn.cool", "a.91porn.best", "91porn.org",
		"apiproxy-device-prod-nlb-abc.us-east-1.amazonaws.com", "tracker42.example", "x.tracker7.example",
		"a7", "c7", "upper.case", "unrelated.example.net",
	}
	for _, name := range names {
		brute := false
		for _, p := range patterns {
			if regexp.MustCompile(p).MatchString(name) {
				brute = true
			}
		}
		if got := len(ix.Sets(name)) > 0; got != brute {
			t.Errorf("%s: prefiltered=%v, full scan=%v", name, got, brute)
		}
	}
}
