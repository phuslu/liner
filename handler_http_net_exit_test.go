package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func netTestExit(open func(context.Context) (net.Conn, error)) *netRegistration {
	r := &netRegistration{exit: true, open: open, idle: make(chan struct{})}
	r.md = &MemoryDialer{Address: "240.1.0.10:3128", Session: r}
	return r
}

func TestNetExitH2Timeout(t *testing.T) {
	for _, tc := range []struct {
		stage string
		fill  int
	}{
		{"open", 64}, {"connect", 63}, {"response", 62},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			s := netTestState(t)
			snap := netTestPublish(t, s, netGatewayRows())
			r := netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 3128)
			synctest.Test(t, func(t *testing.T) {
				req, ri := netTestRequest("nas")
				req.ProtoMajor = 2
				body, pw := io.Pipe()
				defer pw.Close()
				req.Body = body
				blocked := &netBlockedResponse{httptest.NewRecorder(), make(chan struct{}), make(chan struct{})}
				if _, err := (&NetTunnelHandler{State: s}).handshake(blocked, req, ri, r, "exit.liner:3128"); err != nil {
					t.Fatal(err)
				}
				defer r.close()
				defer r.interrupt()
				// The initial RTT ping holds the H2 writer. Each SYN takes one
				// slot in yamux v5.1.0's 64-entry send queue.
				<-blocked.writing
				for range tc.fill {
					if _, err := r.open(t.Context()); err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				req, _ = netTestRequest("desk")
				req.Host, req.RequestURI = "10.0.0.5:5432", "10.0.0.5:5432"
				w := httptest.NewRecorder()
				(&NetForwardHandler{State: s}).ServeHTTP(w, req)
				if w.Code != 502 || time.Since(start) != 10*time.Second || r.streams.Load() != 0 {
					t.Fatalf("status %d after %v, streams %d", w.Code, time.Since(start), r.streams.Load())
				}
				select {
				case <-blocked.expired:
					t.Fatal("interrupted the registration")
				default:
				}
			})
		})
	}
}

func TestNetExitLateOpen(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, peer := net.Pipe()
		defer peer.Close()
		proceed := make(chan struct{})
		r := netTestExit(func(context.Context) (net.Conn, error) {
			<-proceed
			return c, nil
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		start := time.Now()
		conn, err := r.dialExit(ctx, "example.org:443")
		if conn != nil || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != time.Second || r.streams.Load() != 0 {
			t.Fatalf("late open: %v after %v, streams %d", err, time.Since(start), r.streams.Load())
		}
		close(proceed)
		synctest.Wait()
		if _, err := peer.Read(make([]byte, 1)); err != io.EOF || r.streams.Load() != 0 {
			t.Fatal("late result was not discarded exactly once", err)
		}
	})
}

func TestNetExitQuicOpenFrame(t *testing.T) {
	for _, idle := range []time.Duration{-1, time.Second, time.Minute} {
		t.Run(idle.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, peer := net.Pipe()
				defer c.Close()
				defer peer.Close()
				s := netQuicMemorySession{idle: idle}
				ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
				defer cancel()
				start := time.Now()
				time.Sleep(2 * time.Second)
				want := 10 * time.Second
				if idle == time.Second {
					want = 3 * time.Second
				}
				err := s.writeOpenFrame(ctx, c)
				if err == nil || time.Since(start) != want {
					t.Fatalf("frame write: %v after %v", err, time.Since(start))
				}
			})
		})
	}
}

type netExitTestConn struct {
	net.Conn
	response string
	request  string
	deadline time.Time
	onRead   func()
	onClear  func()
	fin      chan struct{}
	closes   int
}

func (c *netExitTestConn) SetWriteDeadline(d time.Time) error {
	c.deadline = d
	if d.IsZero() && c.onClear != nil {
		c.onClear()
	}
	return nil
}

func (c *netExitTestConn) Write(b []byte) (int, error) {
	c.request = string(b)
	return len(b), nil
}

func (c *netExitTestConn) Read(b []byte) (int, error) {
	if c.onRead != nil {
		c.onRead()
	}
	return copy(b, c.response), nil
}

func (c *netExitTestConn) Close() error {
	c.closes++
	if c.fin != nil {
		<-c.fin
	}
	return c.Conn.Close()
}

func TestNetExitHandoff(t *testing.T) {
	for _, stage := range []string{"response", "deadline", "clear", "rejected", "oversized", "success"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, peer := net.Pipe()
				defer peer.Close()
				c := &netExitTestConn{Conn: a, response: "HTTP/1.1 200 OK\r\n\r\nready"}
				r := netTestExit(func(context.Context) (net.Conn, error) {
					return &netTestHalf{Conn: c}, nil
				})
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx = MemoryDialersWith(ctx, &MemoryDialers{Fallback: func(string) (*MemoryDialer, bool) {
					t.Fatal("looked up exit in shared table")
					return nil, false
				}})
				ctx = context.WithValue(ctx, DialerHTTPHeaderContextKey, http.Header{"X-Extra": {"unexpected"}})
				switch stage {
				case "response":
					c.onRead = cancel
				case "deadline":
					c.onRead = func() { time.Sleep(10 * time.Second) }
				case "clear":
					c.onClear = cancel
				case "rejected":
					c.response = "HTTP/1.1 403 Forbidden\r\n\r\nbody"
				case "oversized":
					c.response = strings.Repeat("x", 4096)
				}
				if stage != "success" {
					c.fin = make(chan struct{})
					defer close(c.fin)
				}
				conn, err := r.dialExit(ctx, "example.org:443")
				if !strings.HasPrefix(c.request, "CONNECT example.org:443 HTTP/1.1\r\n") || strings.Contains(c.request, "unexpected") {
					t.Fatal("wrong CONNECT")
				}
				if stage != "success" {
					synctest.Wait()
					if err == nil || conn != nil || r.streams.Load() != 0 || c.closes != 1 {
						t.Fatalf("failed handoff: %v, streams %d, closes %d", err, r.streams.Load(), c.closes)
					}
					return
				}
				cancel()
				time.Sleep(time.Minute)
				if err != nil || r.streams.Load() != 1 || c.closes != 0 || !c.deadline.IsZero() {
					t.Fatal("setup outlived handoff", err)
				}
				if _, ok := conn.(*ConnWithData); !ok {
					t.Fatal("lost HTTPDialer wrapper")
				}
				buf := make([]byte, 5)
				if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != "ready" {
					t.Fatal("lost buffered response", err)
				}
				if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil || r.streams.Load() != 1 {
					t.Fatal("half-close", err)
				}
				conn.Close()
				conn.Close()
				if r.streams.Load() != 0 || c.closes != 1 {
					t.Fatal("double close")
				}
			})
		})
	}
}
