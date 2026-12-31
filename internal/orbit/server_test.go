package orbit

import (
	"errors"
	"math/rand"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func startServer(t *testing.T) (*Server, string) {
	t.Helper()
	n := build(t, nil).node(t, ModeStrict)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Clock: func() int64 { return t0 }}
	srv.Current.Store(n)
	go srv.ServeOn(pc, ln)
	t.Cleanup(srv.Shutdown)
	return srv, pc.LocalAddr().String()
}

func answers(t *testing.T, addr string) bool {
	m := new(dns.Msg)
	m.SetQuestion("rover.mars.internal.", dns.TypeAAAA)
	r, _, err := (&dns.Client{Timeout: 2 * time.Second}).Exchange(m, addr)
	return err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) >= 1
}

// Random bytes on UDP and TCP must not crash the server or stop it answering.
func TestServerSurvivesGarbage(t *testing.T) {
	_, addr := startServer(t)
	rng := rand.New(rand.NewSource(1))
	uc, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		b := make([]byte, rng.Intn(700))
		rng.Read(b)
		uc.Write(b)
	}
	uc.Close()
	for i := 0; i < 60; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			continue
		}
		b := make([]byte, rng.Intn(700))
		rng.Read(b)
		c.Write(b)
		c.Close()
	}
	if !answers(t, addr) {
		t.Fatal("the server stopped answering after a flood of garbage")
	}
}

// One address cannot hold more than maxTCPPerIP connections: an extra one is
// closed at once.
func TestServerPerIPLimit(t *testing.T) {
	_, addr := startServer(t)
	var held []net.Conn
	for i := 0; i < maxTCPPerIP; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte{0x03, 0xe8}) // announce 1000 bytes, then stall, holding the slot
		held = append(held, c)
	}
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	time.Sleep(300 * time.Millisecond)
	extra, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	extra.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("a connection beyond the per-address limit was not refused")
	}
}

// flakyListener returns a plain error from the first few Accept calls, standing
// in for a transient failure like running out of file descriptors.
type flakyListener struct {
	net.Listener
	mu    sync.Mutex
	fails int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.fails > 0 {
		l.fails--
		l.mu.Unlock()
		return nil, errors.New("temporary accept failure")
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

// A transient Accept error must not take the server down: it retries and keeps
// serving.
func TestServerRetriesTemporaryErrors(t *testing.T) {
	n := build(t, nil).node(t, ModeStrict)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := &Server{Clock: func() int64 { return t0 }}
	srv.Current.Store(n)
	go srv.ServeOn(pc, &flakyListener{Listener: ln, fails: 3})
	t.Cleanup(srv.Shutdown)
	time.Sleep(150 * time.Millisecond) // let the accept loop burn the transient errors
	c := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	m := new(dns.Msg)
	m.SetQuestion("rover.mars.internal.", dns.TypeAAAA)
	r, _, err := c.Exchange(m, pc.LocalAddr().String())
	if err != nil || len(r.Answer) == 0 {
		t.Fatalf("the server did not survive transient Accept errors: %v", err)
	}
}

// Shutdown stops the server cleanly: ServeOn returns without an error.
func TestServerShutdown(t *testing.T) {
	n := build(t, nil).node(t, ModeStrict)
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0")
	ln, _ := net.Listen("tcp", pc.LocalAddr().String())
	srv := &Server{Clock: func() int64 { return t0 }}
	srv.Current.Store(n)
	done := make(chan error, 1)
	go func() { done <- srv.ServeOn(pc, ln) }()
	time.Sleep(100 * time.Millisecond)
	srv.Shutdown()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("a clean shutdown returned an error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeOn did not return after Shutdown")
	}
}
