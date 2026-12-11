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

type state struct {
	cfg   Config
	index *Index
}

type Server struct {
	state atomic.Pointer[state]
	add   Adder
	slots chan struct{}

	logMu   sync.Mutex
	lastLog time.Time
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
func Run(ctx context.Context, path string, add Adder, reload <-chan os.Signal) error {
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
			s.state.Store(next)
			writeStatus(hash)
		}
	}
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
	st := s.state.Load()
	name := question.Name.String()
	reply, err := s.forward(query, header.ID, st.index.Upstreams(name, st.cfg.Upstreams), tcp)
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

func (s *Server) forward(query []byte, id uint16, upstreams []string, tcp bool) ([]byte, error) {
	var last error = errors.New("нет резолверов")
	for i, upstream := range upstreams {
		reply, err := exchange(query, upstream, tcp)
		if err == nil {
			var header dnsmessage.Header
			var parser dnsmessage.Parser
			if header, err = parser.Start(reply); err == nil && header.ID != id {
				err = errors.New("ответ на чужой запрос")
			}
			if err == nil && header.RCode == dnsmessage.RCodeServerFailure && i+1 < len(upstreams) {
				continue
			}
		}
		if err == nil {
			return reply, nil
		}
		last = fmt.Errorf("%s: %w", upstream, err)
	}
	return nil, last
}

func exchange(query []byte, upstream string, tcp bool) ([]byte, error) {
	network := "udp"
	if tcp {
		network = "tcp"
	}
	conn, err := net.DialTimeout(network, upstream, upstreamTimeout)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(upstreamTimeout))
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
