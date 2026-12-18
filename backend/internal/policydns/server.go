package policydns

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// upstreamTimeout is a variable so tests need not wait for it.
var upstreamTimeout = 3 * time.Second

const (
	// dnsmasq forwards at most 150 queries at once by default; the bound only
	// keeps a flood from spawning goroutines without limit.
	maxInFlight = 512
)

// StatusPath receives the SHA-256 of the config the handler serves, written
// after each successful load. netOS waits for it before pointing dnsmasq at
// the handler and checks it in Health, so a config the handler refused never
// passes for applied. A variable for tests.
var StatusPath = "/run/netos-policy-dns/loaded"

// Adder puts an address into a kernel set.
type Adder interface {
	Add(set string, ip netip.Addr, timeout uint32) error
}

type PolicySets interface {
	Adder
	Flush(set string) error
}

type state struct {
	cfg   Config
	index *Index
}

type Server struct {
	state atomic.Pointer[state]
	// Serializes the final set writes with clearing and publishing new rules.
	// Waiting for an upstream never holds this lock.
	cutover sync.RWMutex
	add     Adder
	slots   chan struct{}

	logMu   sync.Mutex
	lastLog time.Time

	// Upstream that answered first in the last race; see forward and pick.
	pickMu sync.Mutex
	best   string
	uses   int
	raced  time.Time
	racing *raceRun
}

// raceRun is the race in flight; done closes when it ends. answered is false
// when no upstream replied at all.
type raceRun struct {
	done     chan struct{}
	answered bool
}

func NewServer(cfg Config, index *Index, add Adder) *Server {
	s := &Server{add: add, slots: make(chan struct{}, maxInFlight)}
	s.state.Store(&state{cfg: cfg, index: index})
	return s
}

// ConfigHash is what the handler reports in StatusPath for a config file.
func ConfigHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func load(path string) (*state, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, "", fmt.Errorf("%s: %w", path, err)
	}
	for _, policy := range cfg.Policies {
		slices.Sort(policy.Domains)
		slices.Sort(policy.Sites)
	}
	index, warnings, err := Build(cfg)
	if err != nil {
		return nil, "", err
	}
	for _, warning := range warnings {
		log.Print(warning)
	}
	return &state{cfg: cfg, index: index}, ConfigHash(data), nil
}

// Run serves the config at path until ctx ends. SIGHUP reloads it in place:
// the sockets stay open, so dnsmasq never finds the handler missing. A config
// that fails to load leaves the previous one serving, and its hash is not
// reported.
func Run(ctx context.Context, path string, add PolicySets, reload <-chan os.Signal) error {
	initial, hash, err := load(path)
	if err != nil {
		return err
	}
	s := NewServer(initial.cfg, initial.index, add)
	ready := make(chan error, 1)
	go func() { ready <- s.Serve(ctx, func() { writeStatus(hash) }) }()
	for {
		select {
		case err := <-ready:
			return err
		case <-reload:
			next, hash, err := load(path)
			if err != nil {
				log.Printf("конфигурация не перечитана, работает прежняя: %v", err)
				continue
			}
			if next.cfg.Listen != s.state.Load().cfg.Listen {
				log.Printf("адрес прослушивания меняется только перезапуском")
				continue
			}
			if err := s.replace(next, add); err != nil {
				log.Printf("конфигурация не применена: %v", err)
				continue
			}
			writeStatus(hash)
		}
	}
}

func (s *Server) replace(next *state, sets PolicySets) error {
	prev := s.state.Load()
	bySet := make(map[string]Policy, len(prev.cfg.Policies))
	for _, p := range prev.cfg.Policies {
		bySet[p.Set] = p
	}
	s.cutover.Lock()
	defer s.cutover.Unlock()
	for _, p := range next.cfg.Policies {
		old, reused := bySet[p.Set]
		if !reused {
			continue
		}
		if slices.Equal(old.Domains, p.Domains) && slices.Equal(old.Sites, p.Sites) && (len(p.Sites) == 0 || prev.cfg.Data == next.cfg.Data) {
			continue
		}
		// Apply prepared this set earlier; replies served by the old index
		// between that flush and this reload may have filled it again.
		if err := sets.Flush(p.Set); err != nil {
			return fmt.Errorf("очистка %s: %w", p.Set, err)
		}
	}
	s.state.Store(next)
	// Upstreams may have changed: let the next query race instead of keeping
	// a winner chosen against the old list.
	s.pickMu.Lock()
	s.best = ""
	s.racing = nil // its waiters retry with next; new queries start their own race
	s.pickMu.Unlock()
	return nil
}

func writeStatus(hash string) {
	if err := os.WriteFile(StatusPath, []byte(hash+"\n"), 0o644); err != nil {
		log.Printf("состояние не записано: %v", err)
	}
}

// Serve listens on the config's address and calls listening once both
// sockets accept queries.
func (s *Server) Serve(ctx context.Context, listening func()) error {
	listen := s.state.Load().cfg.Listen
	packets, err := net.ListenPacket("udp", listen)
	if err != nil {
		return err
	}
	stream, err := net.Listen("tcp", listen)
	if err != nil {
		packets.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		packets.Close()
		stream.Close()
	}()
	if listening != nil {
		listening()
	}
	errs := make(chan error, 2)
	go func() { errs <- s.serveUDP(packets) }()
	go func() { errs <- s.serveTCP(stream) }()
	err = <-errs
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// packets recycles 64 KiB receive buffers: allocating and zeroing two of
// them per query was most of the handler's CPU time.
var packets = sync.Pool{New: func() any { return new([65535]byte) }}

func (s *Server) serveUDP(conn net.PacketConn) error {
	buf := packets.Get().(*[65535]byte)
	defer packets.Put(buf)
	for {
		n, from, err := conn.ReadFrom(buf[:])
		if err != nil {
			return err
		}
		query := append([]byte(nil), buf[:n]...)
		s.slots <- struct{}{}
		go func() {
			defer func() { <-s.slots }()
			if reply := s.Handle(query, false); reply != nil {
				_, _ = conn.WriteTo(reply, from)
			}
		}()
	}
}

func (s *Server) serveTCP(listener net.Listener) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer conn.Close()
			for {
				_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
				query, err := readTCP(conn)
				if err != nil {
					return
				}
				reply := s.Handle(query, true)
				if reply == nil || writeTCP(conn, reply) != nil {
					return
				}
			}
		}()
	}
}

// Handle forwards one query and fills policy sets from the answer before
// returning it. A query it cannot parse gets no reply. When an address
// cannot be added the answer is withheld (SERVFAIL): the client must not
// connect around a VPN or block policy.
func (s *Server) Handle(query []byte, tcp bool) []byte {
	var parser dnsmessage.Parser
	header, err := parser.Start(query)
	if err != nil {
		return nil
	}
	question, err := parser.Question()
	if err != nil {
		return nil
	}
	name := question.Name.String()
	for attempt := 0; attempt < 2; attempt++ {
		st := s.state.Load()
		reply, err := s.forward(st, query, header.ID, st.index.Upstreams(name, st.cfg.Upstreams), tcp)
		s.cutover.RLock()
		if st == s.state.Load() {
			reply = s.complete(st, name, header, question, reply, err)
			s.cutover.RUnlock()
			return reply
		}
		s.cutover.RUnlock()
		// Split DNS may also have changed: ask the current upstream anew.
	}
	return serverFailure(header, question)
}

func (s *Server) complete(st *state, name string, header dnsmessage.Header, question dnsmessage.Question, reply []byte, err error) []byte {
	if err != nil {
		s.logf("%s: %v", name, err)
		return serverFailure(header, question)
	}
	sets := st.index.Sets(name)
	if len(sets) == 0 {
		return reply
	}
	for _, ip := range answerIPv4(reply) {
		for _, set := range sets {
			if err := s.add.Add(set, ip, st.cfg.Timeout); err != nil {
				s.logf("%s: адрес %s не добавлен в %s, ответ не выдан: %v", name, ip, set, err)
				return serverFailure(header, question)
			}
		}
	}
	return reply
}

// Same cadence as dnsmasq without strict-order (FORWARD_TEST, FORWARD_TIME):
// every 50 queries or 20 seconds all upstreams are asked again, so a faster
// or recovered one is noticed.
const (
	raceEvery    = 50
	raceInterval = 20 * time.Second
)

// forward picks upstreams the way dnsmasq does: the query goes to the one that
// answered first last time; a race asks all of them at once. Trying them in
// list order made every query wait for a dead first upstream (3 s each) and
// pinned a slow one even when the next answered three times faster.
func (s *Server) forward(st *state, query []byte, id uint16, upstreams []string, tcp bool) ([]byte, error) {
	switch len(upstreams) {
	case 0:
		return nil, errors.New("нет резолверов")
	case 1:
		reply, _, err := ask(context.Background(), query, id, upstreams[0], tcp)
		return reply, err
	}
	preferred, run, claimed := s.pick(st, upstreams)
	if run != nil && !claimed {
		<-run.done
		if !run.answered {
			// Every upstream just timed out: asking them again would double
			// the wait and the traffic of a full outage.
			return nil, errors.New("резолверы не ответили")
		}
		preferred = s.known(upstreams)
	}
	if preferred == "" {
		var err error
		if claimed {
			defer func() { s.endRace(run, err == nil) }()
		}
		var reply []byte
		reply, err = s.race(st, query, id, upstreams, tcp)
		return reply, err
	}
	reply, failed, err := ask(context.Background(), query, id, preferred, tcp)
	if err == nil && !failed {
		return reply, nil
	}
	rest := slices.DeleteFunc(slices.Clone(upstreams), func(u string) bool { return u == preferred })
	other, raceErr := s.race(st, query, id, rest, tcp)
	if raceErr != nil && failed {
		return reply, nil // its refusal beats no answer at all
	}
	return other, raceErr
}

// pick returns the upstream to ask alone. "" with claimed set means this
// query runs the race that is due; only one does at a time, so a burst of
// queries neither multiplies upstream traffic nor leaves goroutines waiting
// on a silent upstream. Until a winner is known the others wait for that race
// (run without claimed). Generated split rules have one upstream each, so only
// the root list gets here and one remembered winner is enough.
func (s *Server) pick(st *state, upstreams []string) (preferred string, run *raceRun, claimed bool) {
	s.pickMu.Lock()
	defer s.pickMu.Unlock()
	if s.state.Load() != st {
		// Reloaded since the query read st: race alone, it will be retried;
		// a registered race over the old list would hold the new queries.
		return "", nil, false
	}
	s.uses++
	known := s.best != "" && slices.Contains(upstreams, s.best)
	switch {
	case s.racing == nil && (!known || s.uses > raceEvery || time.Since(s.raced) > raceInterval):
		s.racing = &raceRun{done: make(chan struct{})}
		return "", s.racing, true
	case known:
		return s.best, nil, false
	default:
		return "", s.racing, false
	}
}

// known is the remembered upstream if it serves this list; "" makes the
// caller race on its own: upstreams replied but none won, or a reload came.
func (s *Server) known(upstreams []string) string {
	s.pickMu.Lock()
	defer s.pickMu.Unlock()
	if slices.Contains(upstreams, s.best) {
		return s.best
	}
	return ""
}

func (s *Server) endRace(run *raceRun, answered bool) {
	s.pickMu.Lock()
	defer s.pickMu.Unlock()
	run.answered = answered
	close(run.done)
	if s.racing == run {
		s.racing = nil
	}
}

type answer struct {
	upstream string
	reply    []byte
	failed   bool
	err      error
}

// race asks every upstream at once and returns the first real answer; the
// rest are cancelled. A refusal wins only when nothing else answers. An error
// means no upstream replied at all. The winner is kept only while st, the
// configuration the query began with, is still current.
func (s *Server) race(st *state, query []byte, id uint16, upstreams []string, tcp bool) ([]byte, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answers := make(chan answer, len(upstreams))
	for _, upstream := range upstreams {
		go func() {
			reply, failed, err := ask(ctx, query, id, upstream, tcp)
			answers <- answer{upstream, reply, failed, err}
		}()
	}
	var refusal []byte
	last := errors.New("нет резолверов")
	for range upstreams {
		a := <-answers
		switch {
		case a.err != nil:
			last = a.err
		case a.failed:
			refusal = a.reply
		default:
			s.pickMu.Lock()
			if s.state.Load() == st { // replace resets best after storing the next state
				s.best, s.uses, s.raced = a.upstream, 0, time.Now()
			}
			s.pickMu.Unlock()
			return a.reply, nil
		}
	}
	if refusal != nil {
		return refusal, nil
	}
	return nil, last
}

// ask sends one query. failed marks SERVFAIL or REFUSED: that upstream did not
// resolve the name, another may, as dnsmasq treats them.
func ask(ctx context.Context, query []byte, id uint16, upstream string, tcp bool) ([]byte, bool, error) {
	reply, err := exchange(ctx, query, upstream, tcp)
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", upstream, err)
	}
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err == nil && header.ID != id {
		err = errors.New("ответ на чужой запрос")
	}
	if err != nil {
		return nil, false, fmt.Errorf("%s: %w", upstream, err)
	}
	return reply, header.RCode == dnsmessage.RCodeServerFailure || header.RCode == dnsmessage.RCodeRefused, nil
}

func exchange(ctx context.Context, query []byte, upstream string, tcp bool) ([]byte, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	conn, err := (&net.Dialer{Timeout: upstreamTimeout}).DialContext(ctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(upstreamTimeout))
	// A lost race ends the wait at once instead of at the timeout.
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if tcp {
		if err := writeTCP(conn, query); err != nil {
			return nil, err
		}
		return readTCP(conn)
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := packets.Get().(*[65535]byte)
	defer packets.Put(buf)
	n, err := conn.Read(buf[:])
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), buf[:n]...), nil
}

func readTCP(r io.Reader) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(r, size[:]); err != nil {
		return nil, err
	}
	msg := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeTCP(w io.Writer, msg []byte) error {
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(msg)), uint16(len(msg)))
	_, err := w.Write(append(frame, msg...))
	return err
}

// answerIPv4 lists A records of a successful answer, CNAME chain included.
func answerIPv4(reply []byte) []netip.Addr {
	var parser dnsmessage.Parser
	header, err := parser.Start(reply)
	if err != nil || header.RCode != dnsmessage.RCodeSuccess {
		return nil
	}
	if err := parser.SkipAllQuestions(); err != nil {
		return nil
	}
	var out []netip.Addr
	for {
		h, err := parser.AnswerHeader()
		if err != nil {
			return out
		}
		if h.Type != dnsmessage.TypeA || h.Class != dnsmessage.ClassINET {
			if parser.SkipAnswer() != nil {
				return out
			}
			continue
		}
		a, err := parser.AResource()
		if err != nil {
			return out
		}
		out = append(out, netip.AddrFrom4(a.A))
	}
}

func serverFailure(query dnsmessage.Header, question dnsmessage.Question) []byte {
	header := dnsmessage.Header{ID: query.ID, Response: true, OpCode: query.OpCode, RecursionDesired: query.RecursionDesired, RecursionAvailable: true, RCode: dnsmessage.RCodeServerFailure}
	builder := dnsmessage.NewBuilder(nil, header)
	if builder.StartQuestions() != nil || builder.Question(question) != nil {
		return nil
	}
	msg, err := builder.Finish()
	if err != nil {
		return nil
	}
	return msg
}

// logf keeps a failing resolver or ipset from writing a journal line per query.
func (s *Server) logf(format string, args ...any) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	if time.Since(s.lastLog) < 10*time.Second {
		return
	}
	s.lastLog = time.Now()
	log.Printf(format, args...)
}
