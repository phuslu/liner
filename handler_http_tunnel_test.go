package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTunnelPeerClose(t *testing.T) {
	for _, tc := range []struct {
		name             string
		h2, tcp, replace bool
	}{
		{"http1-memory", false, false, false},
		{"http2-tcp", true, true, false},
		{"http2-replaced", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			table := netTestDialers()
			h := hostsTunnel(t, table)
			addr := "240.8.0.1:22"
			if tc.tcp {
				ln := must(net.Listen("tcp", "127.0.0.1:0"))
				addr = ln.Addr().String()
				ln.Close()
				h.listens = nil
			}
			done := make(chan struct{})
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				defer close(done)
				ri := &HTTPRequestInfo{AuthUserInfo: AuthUserInfo{Username: "node", Password: "test"}}
				h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), HTTPRequestInfoContextKey, ri)))
			}))
			s.EnableHTTP2 = tc.h2
			s.StartTLS()
			defer s.Close()
			host, port, _ := net.SplitHostPort(addr)
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			var body io.Reader
			if tc.h2 {
				pr, pw := io.Pipe()
				defer pw.Close()
				body = pr
			}
			req := must(http.NewRequestWithContext(ctx, "POST", s.URL+HTTPTunnelReverseTCPPathPrefix+host+"/"+port+"/", body))
			resp, err := s.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 || (resp.ProtoMajor == 2) != tc.h2 {
				t.Fatalf("registration: %s %s", resp.Proto, resp.Status)
			}
			for table.Size() == 0 && ctx.Err() == nil {
				time.Sleep(time.Millisecond)
			}
			md, ok := table.Load(addr)
			if !ok {
				t.Fatal("missing registration")
			}
			var want *MemoryDialer
			if tc.replace {
				want = &MemoryDialer{Address: addr, CreatedAt: md.CreatedAt + 1}
				table.Store(addr, want)
			}
			resp.Body.Close()
			select {
			case <-done:
			case <-time.After(time.Second):
				t.Fatal("handler still waiting after peer closed")
			}
			if got, _ := table.Load(addr); got != want {
				t.Fatal("stale or lost registration")
			}
			if tc.tcp {
				ln, err := net.Listen("tcp", addr)
				if err != nil {
					t.Fatal(err)
				}
				ln.Close()
			}
		})
	}
}
