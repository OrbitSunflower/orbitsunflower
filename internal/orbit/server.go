package orbit

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const (
	maxTCPConns   = 128              // open TCP connections at once
	maxTCPPerIP   = 8                // open TCP connections from one address
	tcpIdle       = 5 * time.Second  // between reads on one connection
	tcpLifetime   = 30 * time.Second // whole connection, to foil a slow client
	maxPerConnQrs = 100              // queries served on one connection
)

// Server answers from whichever node is current, so a new bundle can take
// over without dropping a query.
type Server struct {
	Current atomic.Pointer[Node]
	Clock   func() int64

	once sync.Once
	done chan struct{}
	wg   sync.WaitGroup

	mu      sync.Mutex // guards closers, closed and perIP
	closers []io.Closer
	closed  bool
	perIP   map[string]int
}

func (v *Server) init() {
	v.once.Do(func() { v.done = make(chan struct{}); v.perIP = map[string]int{} })
}

// register records listeners to close on shutdown, closing them at once if a
// shutdown already happened.
func (v *Server) register(cs ...io.Closer) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.closers = append(v.closers, cs...)
	if v.closed {
		for _, c := range cs {
			c.Close()
		}
	}
}

// Serve answers on UDP and TCP until a listener fails or Shutdown is called.
func (v *Server) Serve(addr string) error {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		pc.Close()
		return err
	}
	return v.ServeOn(pc, ln)
}

// answer runs one query behind a recover, so a panic on one request cannot take
// the node down.
func (v *Server) answer(query []byte, limit int) (resp []byte) {
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintln(os.Stderr, "recovered from a panic answering a query:", r)
			resp = nil
		}
	}()
	return v.Current.Load().Answer(query, v.Clock(), limit)
}

// ServeOn answers on listeners that are already open.
func (v *Server) ServeOn(pc net.PacketConn, ln net.Listener) error {
	v.init()
	v.register(pc, ln)
	failed := make(chan error, 2)
	go func() {
		buf := make([]byte, 65535)
		delay := time.Duration(0)
		for {
			size, from, err := pc.ReadFrom(buf)
			if err != nil {
				if !v.retry(err, &delay) {
					failed <- err
					return
				}
				continue
			}
			delay = 0
			if resp := v.answer(buf[:size], 0); resp != nil {
				pc.WriteTo(resp, from)
			}
		}
	}()
	go func() {
		slots := make(chan struct{}, maxTCPConns)
		delay := time.Duration(0)
		for {
			c, err := ln.Accept()
			if err != nil {
				if !v.retry(err, &delay) {
					failed <- err
					return
				}
				continue
			}
			delay = 0
			select {
			case slots <- struct{}{}:
			default:
				c.Close() // too many connections overall
				continue
			}
			if !v.takeIP(c) {
				c.Close() // too many from this address
				<-slots
				continue
			}
			v.wg.Add(1)
			go func() {
				defer func() { v.releaseIP(c); c.Close(); <-slots; v.wg.Done() }()
				v.stream(c)
			}()
		}
	}()
	err := <-failed
	select {
	case <-v.done:
		v.wg.Wait()
		return nil // a deliberate shutdown
	default:
		return err
	}
}

// Shutdown stops accepting and closes the listeners, then waits for the
// connections in flight to finish.
func (v *Server) Shutdown() {
	v.init()
	v.mu.Lock()
	first := !v.closed
	v.closed = true
	cs := append([]io.Closer(nil), v.closers...)
	v.mu.Unlock()
	if first {
		close(v.done)
	}
	for _, c := range cs {
		c.Close()
	}
	v.wg.Wait()
}

// retry decides what to do after a listener error. A closed socket or a
// shutdown ends the loop; any other error is treated as transient, so the
// server waits a little, longer each time up to a second, and carries on rather
// than letting one hiccup take the node down.
func (v *Server) retry(err error, delay *time.Duration) bool {
	if errors.Is(err, net.ErrClosed) {
		return false
	}
	select {
	case <-v.done:
		return false
	default:
	}
	if *delay == 0 {
		*delay = 5 * time.Millisecond
	} else if *delay *= 2; *delay > time.Second {
		*delay = time.Second
	}
	fmt.Fprintln(os.Stderr, "listener error, retrying:", err)
	time.Sleep(*delay)
	return true
}

func remoteIP(c net.Conn) string {
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		return a.IP.String()
	}
	return c.RemoteAddr().String()
}

func (v *Server) takeIP(c net.Conn) bool {
	ip := remoteIP(c)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.perIP[ip] >= maxTCPPerIP {
		return false
	}
	v.perIP[ip]++
	return true
}

func (v *Server) releaseIP(c net.Conn) {
	ip := remoteIP(c)
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.perIP[ip]--; v.perIP[ip] <= 0 {
		delete(v.perIP, ip)
	}
}

func (v *Server) stream(c net.Conn) {
	hard := time.Now().Add(tcpLifetime)
	for served := 0; served < maxPerConnQrs; served++ {
		deadline := time.Now().Add(tcpIdle)
		if deadline.After(hard) {
			deadline = hard
		}
		c.SetDeadline(deadline)
		var size [2]byte
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, query); err != nil {
			return
		}
		resp := v.answer(query, 65535)
		if resp == nil {
			return
		}
		out := binary.BigEndian.AppendUint16(nil, uint16(len(resp)))
		if _, err := c.Write(append(out, resp...)); err != nil {
			return
		}
	}
}
