package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/phuslu/log"
	"golang.org/x/crypto/ssh"
)

type hostsOpen func(context.Context) (net.Conn, error)

func (f hostsOpen) Open(ctx context.Context) (net.Conn, error) { return f(ctx) }

// A real loopback endpoint behind a memory registration lets the TLS and
// proxy stacks see exactly what would arrive at the far end of a tunnel.
func hostsEndpoint(t *testing.T, addr string) *MemoryDialers {
	t.Helper()
	cfg := &Config{}
	cfg.Global.Hosts = map[string]string{"hop": "240.8.0.1", "target": "240.8.0.2"}
	table := hostsTable(t, cfg)
	md := &MemoryDialer{Address: "240.8.0.1:443", Session: hostsOpen(func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "tcp", addr) })}
	table.Store(md.Address, md)
	// Any accidental shortcut for the final target would fail before CONNECT.
	table.Store("240.8.0.2:22", &MemoryDialer{Address: "240.8.0.2:22"})
	return table
}

func TestHostsWebAndForward(t *testing.T) {
	for _, scheme := range []string{"http", "https", "tcp"} {
		t.Run(scheme, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				sni := ""
				if r.TLS != nil {
					sni = r.TLS.ServerName
				}
				fmt.Fprintf(w, "%s/%s", r.Host, sni)
			}))
			if scheme == "https" {
				server.StartTLS()
			} else {
				server.Start()
			}
			defer server.Close()
			table := hostsEndpoint(t, server.Listener.Addr().String())
			var logs bytes.Buffer
			local := &LocalDialer{Logger: slog.New(slog.NewJSONHandler(&logs, nil))}
			tr := &http.Transport{DialContext: local.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}
			defer tr.CloseIdleConnections()
			for _, target := range []string{"hop.liner:443", "240.8.0.1:443"} {
				pass := scheme + "://" + target
				ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
				defer cancel()
				ctx = context.WithValue(ctx, HTTPRequestInfoContextKey, &HTTPRequestInfo{})
				h := HTTPWebProxyHandler{Pass: pass, MemoryDialers: table, Transport: tr}
				if err := h.Load(ctx); err != nil {
					t.Fatal(err)
				}
				req := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
				req.Host = target
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				want := target + "/"
				if scheme == "https" && target == "hop.liner:443" {
					want += "hop.liner"
				}
				if w.Code != 200 || !strings.HasSuffix(w.Body.String(), want) {
					t.Fatalf("%s web: %d %q, want %q", pass, w.Code, w.Body.String(), want)
				}
				if scheme == "tcp" {
					continue
				}
				forward := HTTPForwardHandler{MemoryDialers: table, LocalDialer: local, LocalTransport: tr, GeoResolver: &GeoResolver{}}
				forward.Config.Forward.Policy = "bypass_auth"
				if err := forward.Load(ctx); err != nil {
					t.Fatal(err)
				}
				req = httptest.NewRequestWithContext(ctx, "GET", pass+"/", nil)
				w = httptest.NewRecorder()
				forward.ServeHTTP(w, req)
				if w.Code != 200 || w.Body.String() != want {
					t.Fatalf("%s forward: %d %q", pass, w.Code, w.Body.String())
				}
				if !strings.Contains(logs.String(), `"memory_dialer_address":"`+target+`"`) {
					t.Fatalf("lost original name: %s", logs.String())
				}
			}
		})
	}
}

func hostsRead(t *testing.T, ctx context.Context, d Dialer, target, want string) {
	t.Helper()
	c, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	buf := make([]byte, len(want))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != want {
		t.Fatalf("%T %s: %q, %v", d, target, buf, err)
	}
}

func TestHostsHTTPUpstream(t *testing.T) {
	for _, proto := range []int{1, 2, 3} {
		t.Run(fmt.Sprint(proto), func(t *testing.T) {
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != proto || r.Method != "CONNECT" {
					http.Error(w, "unexpected protocol", 400)
					return
				}
				w.WriteHeader(200)
				fmt.Fprintf(w, "%s/%s!", r.Host, r.TLS.ServerName)
				w.(http.Flusher).Flush()
			})
			var addr net.Addr
			if proto == 3 {
				addr = netTestHTTP3Server(t, handler)
			} else {
				server := httptest.NewUnstartedServer(handler)
				server.EnableHTTP2 = proto == 2
				server.StartTLS()
				defer server.Close()
				addr = server.Listener.Addr()
			}
			table := hostsEndpoint(t, addr.String())
			ctx, cancel := context.WithTimeout(MemoryDialersWith(t.Context(), table), 8*time.Second)
			defer cancel()
			for _, host := range []string{"hop.liner", "240.8.0.1"} {
				var d Dialer
				underlay := tunTestDialer(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("unexpected underlay") })
				switch proto {
				case 1:
					d = &HTTPDialer{Host: host, TLS: true, Insecure: true, Dialer: underlay}
				case 2:
					h := &HTTP2Dialer{Host: host, Insecure: true, Dialer: underlay}
					defer h.CloseIdleConnections()
					d = h
				case 3:
					if host != "hop.liner" {
						continue
					}
					ip, port, _ := net.SplitHostPort(addr.String())
					host = ip
					h := &HTTP3Dialer{Host: host, Port: port, Insecure: true, DnsResolver: &DnsResolver{localNames: true}}
					defer h.CloseIdleConnections()
					d = h
				}
				sni := ""
				if host == "hop.liner" {
					sni = host
				}
				hostsRead(t, ctx, d, "target.liner:22", "target.liner:22/"+sni+"!")
			}
		})
	}
}

func TestHostsSSHJump(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &Config{}
	cfg.Global.Hosts = map[string]string{"target": "240.9.0.1"}
	remote := hostsTable(t, cfg)
	remote.Store("240.9.0.1:22", &MemoryDialer{Address: "240.9.0.1:22", Session: hostsOpen(func(context.Context) (net.Conn, error) {
		c, p := net.Pipe()
		go func() { defer p.Close(); io.WriteString(p, "remote") }()
		return c, nil
	})})
	h := &SshHandler{Logger: log.Logger{Level: log.PanicLevel}, MemoryDialers: remote, sshConfig: &ssh.ServerConfig{NoClientAuth: true}}
	h.LocalDialer = tunTestDialer(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("unexpected local dial")
	})
	h.sshConfig.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.handleConn(ctx, c)
		}
	}()
	table := hostsEndpoint(t, ln.Addr().String())
	for _, host := range []string{"hop.liner", "240.8.0.1"} {
		d := &SSHDialer{Host: host, Port: "443", Username: "user", Dialer: &LocalDialer{}}
		for _, target := range []string{"target.liner:22", "240.9.0.1:22"} {
			hostsRead(t, MemoryDialersWith(ctx, table), d, target, "remote")
		}
		if _, err := d.DialContext(MemoryDialersWith(ctx, table), "tcp", "missing.liner:22"); err == nil || !strings.Contains(err.Error(), "memory address is not exists") {
			t.Fatalf("unknown SSH jump target: %v", err)
		}
		d.CloseIdleConnections()
	}
}

func hostsProxyPair(t *testing.T) (*MemoryDialers, net.Conn) {
	t.Helper()
	client, proxy := tunTestTCPPair(t)
	table := hostsEndpoint(t, "")
	table.Store("240.8.0.1:443", &MemoryDialer{Address: "240.8.0.1:443", Session: hostsOpen(func(context.Context) (net.Conn, error) { return client, nil })})
	return table, proxy
}

func TestHostsSOCKSUpstream(t *testing.T) {
	for _, host := range []string{"hop.liner", "240.8.0.1"} {
		table, proxy := hostsProxyPair(t)
		go func() {
			defer proxy.Close()
			var b [3]byte
			if _, err := io.ReadFull(proxy, b[:]); err != nil {
				return
			}
			proxy.Write([]byte{5, 0})
			want := "\x05\x01\x00\x03\x0ctarget.liner\x00\x16"
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(proxy, buf); err != nil || string(buf) != want {
				return
			}
			proxy.Write([]byte("\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x16ok"))
		}()
		d := &SocksDialer{Host: host, Port: "443", Socks5H: true, Dialer: &LocalDialer{}}
		hostsRead(t, MemoryDialersWith(t.Context(), table), d, "target.liner:22", "ok")
	}
}

func TestHostsMultiHop(t *testing.T) {
	cfg := newNetConfig(t)
	cfg.Global.Hosts = map[string]string{"manual": "240.8.0.1"}
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netTestRows())
	s, table, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	snap := s.snapshot.Load()
	netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22) // Not exposed.
	ctx := MemoryDialersWith(t.Context(), table)
	for _, proto := range []string{"http", "http2", "ssh"} {
		t.Run(proto, func(t *testing.T) {
			for _, host := range []string{"Remote.LINER.", "manual.liner", "box.liner", "nas.liner", "bad.name.liner"} {
				var got string
				first := tunTestDialer(func(_ context.Context, _, addr string) (net.Conn, error) {
					got = addr
					return nil, net.ErrClosed
				})
				var second Dialer
				switch proto {
				case "http":
					second = &HTTPDialer{Host: host, Port: "22", Dialer: first}
				case "http2":
					second = &HTTP2Dialer{Host: host, Port: "22", Dialer: first}
				case "ssh":
					second = &SSHDialer{Host: host, Port: "22", Dialer: first}
				}
				_, err := second.DialContext(ctx, "tcp", "target.liner:22")
				want := ""
				if host == "Remote.LINER." {
					want = host + ":22"
				}
				if err == nil || got != want {
					t.Fatalf("%s: first hop got %q, want %q (err %v)", host, got, want, err)
				}
			}
		})
	}

	// The first proxy is a local registration. The second proxy and final
	// target are both CONNECT authorities, not local lookup requests.
	for _, first := range []string{"hop.liner", "240.8.0.1"} {
		table, proxy := hostsProxyPair(t)
		go func() {
			defer proxy.Close()
			br := bufio.NewReader(proxy)
			for _, host := range []string{"second.liner:80", "target.liner:22"} {
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != "CONNECT" || req.Host != host {
					return
				}
				req.Body.Close()
				io.WriteString(proxy, "HTTP/1.1 200 OK\r\n\r\n")
			}
			io.WriteString(proxy, "ok")
		}()
		d := &HTTPDialer{Host: "second.liner", Dialer: &HTTPDialer{Host: first, Port: "443", Dialer: &LocalDialer{}}}
		hostsRead(t, MemoryDialersWith(t.Context(), table), d, "target.liner:22", "ok")
	}
}
