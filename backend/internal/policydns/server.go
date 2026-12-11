package policydns

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"sync"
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

// Adder puts an address into a kernel set.
type Adder interface {
	Add(set string, ip netip.Addr, timeout uint32) error
}

type Server struct {
	cfg   Config
	index *Index
	add   Adder
	slots chan struct{}

	logMu   sync.Mutex
	lastLog time.Time
}

func NewServer(cfg Config, index *Index, add Adder) *Server {
	return &Server{cfg: cfg, index: index, add: add, slots: make(chan struct{}, maxInFlight)}
}

// Run loads the config and serves until ctx ends.
func Run(ctx context.Context, path string, add Adder) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	index, warnings, err := Build(cfg)
	if err != nil {
		return err
	}
	for _, warning := range warnings {
		log.Print(warning)
	}
	return NewServer(cfg, index, add).Serve(ctx)
}

func (s *Server) Serve(ctx context.Context) error {
	packets, err := net.ListenPacket("udp", s.cfg.Listen)
	if err != nil {
		return err
	}
	stream, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		packets.Close()
		return err
	}
	go func() {
		<-ctx.Done()
		packets.Close()
		stream.Close()
	}()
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
// returning it. A query it cannot parse gets no reply.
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
	reply, err := s.forward(query, header.ID, s.index.Upstreams(name, s.cfg.Upstreams), tcp)
	if err != nil {
		// SERVFAIL lets dnsmasq (strict-order) try its next server.
		s.logf("%s: %v", name, err)
		return serverFailure(header, question)
	}
	sets := s.index.Sets(name)
	if len(sets) == 0 {
		return reply
	}
	for _, ip := range answerIPv4(reply) {
		for _, set := range sets {
			if err := s.add.Add(set, ip, s.cfg.Timeout); err != nil {
				// The answer is still returned: refusing it would break the
				// name, while a missed address only costs the policy route.
				s.logf("%s: адрес %s не добавлен в %s: %v", name, ip, set, err)
			}
		}
	}
	return reply
}

func (s *Server) forward(query []byte, id uint16, upstreams []string, tcp bool) ([]byte, error) {
	var last error = errors.New("нет резолверов")
	for _, upstream := range upstreams {
		reply, err := exchange(query, upstream, tcp)
		if err == nil {
			var header dnsmessage.Header
			var parser dnsmessage.Parser
			if header, err = parser.Start(reply); err == nil && header.ID != id {
				err = errors.New("ответ на чужой запрос")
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
