package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type directRelayEntry struct {
	*HTTPWebConsoleHandler
	port               string
	connects, posts    atomic.Int32
	holdAdvertisements atomic.Bool
}

func directRelayRows() string {
	return netRelayRows() + "desk," + consoleDigest(netTestToken) + ",default,240.128.0.10,0,1,,*,,0,,,,\n"
}

func startDirectRelayEntry(t *testing.T, name, rows string, disabled bool) *directRelayEntry {
	t.Helper()
	cfg := newNetConfig(t)
	cfg.Https[0].ServerName = []string{name}
	cfg.Https[0].Forward.Log = false
	c := cfg.Https[0].Web[0].Console
	c.Export = "*"
	if disabled {
		c.Direct = new(false)
	}
	writeNetFile(t, c.DeviceTable, rows)
	e := &directRelayEntry{HTTPWebConsoleHandler: testConsole(t, cfg)}
	h := netTestServer(e.State)
	h.Hostnames = cfg.Https[0].ServerName
	h.WebHandler = e.HTTPWebConsoleHandler
	h.TunnelHandler.(*NetTunnelHandler).Config = cfg.Https[0]
	h.ForwardHandler.(*NetForwardHandler).Config = cfg.Https[0]
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Exercise a live denial before withdrawal reaches this parent.
		if r.URL.Path == "/console/api/advertise" && e.holdAdvertisements.Load() {
			w.WriteHeader(503)
			return
		}
		h.ServeHTTP(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	_, e.port, _ = net.SplitHostPort(server.Listener.Addr().String())
	pc, err := net.ListenPacket("udp4", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	q := &http3.Server{TLSConfig: &tls.Config{Certificates: server.TLS.Certificates}, ConnContext: func(ctx context.Context, q *quic.Conn) context.Context {
		return context.WithValue(ctx, TLSClientHelloInfoContextKey, &TLSClientInfo{ConnOps: &ConnOps{QuicConn: q}})
	}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "CONNECT" && r.Header.Get("Proxy-Authorization") != "" {
			e.connects.Add(1)
		}
		if r.Method == "POST" && r.URL.Path == netRelayDirectPath {
			e.posts.Add(1)
		}
		h.ServeHTTP(w, r)
	})}
	go q.Serve(pc)
	t.Cleanup(func() { q.Close() })
	return e
}

func (e *directRelayEntry) tunnel(t *testing.T, child *directRelayEntry, scheme, device, listen string) (*TunnelHandler, func()) {
	t.Helper()
	var h *TunnelHandler
	if child == nil {
		h = directTestNode(t, 5432)
	} else {
		h = &TunnelHandler{RelayHandler: &NetRelayHandler{State: child.State}, LocalDialer: &net.Dialer{}}
	}
	h.Config.Dialer = scheme
	h.Config.RemoteListen = []string{listen}
	h.Dialers = map[string]string{scheme: scheme + "://" + device + ".liner:" + netTestToken + "@" + e.ServerName + ":" + e.port + "?resolve=127.0.0.1"}
	if err := h.Load(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); h.Serve(ctx) }()
	stop := func() { cancel(); <-done }
	t.Cleanup(stop)
	if child == nil {
		waitDirectAccess(t, func() bool { return e.State.services.Size() == 1 })
	} else {
		waitDirectAccess(t, func() bool {
			r, ok := e.State.relays.Load(device)
			if !ok {
				return false
			}
			e.State.mu.Lock()
			defer e.State.mu.Unlock()
			return r.relaySeq != 0
		})
	}
	return h, stop
}

func (e *directRelayEntry) access(t *testing.T) *directAccessTest {
	d := &HTTP3Dialer{Host: e.ServerName, Resolve: "127.0.0.1", Port: e.port, Username: "desk.liner", Password: netTestToken, Logger: slog.Default()}
	t.Cleanup(d.CloseIdleConnections)
	return &directAccessTest{d: d}
}

func TestNetRelayDirectTLS(t *testing.T) {
	if os.Getenv("LINER_DIRECT_RELAY_TEST") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestNetRelayDirectTLS$", "-test.timeout=60s", "-test.v")
		cmd.Env = append(os.Environ(), "LINER_DIRECT_RELAY_TEST=1", "GODEBUG="+os.Getenv("GODEBUG")+",http2xconnect=1,x509usefallbackroots=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
		out, err := cmd.CombinedOutput()
		for _, user := range []string{"desk", "nas", "box", "db"} {
			if bytes.Contains(out, []byte(netTestToken)) || bytes.Contains(out, []byte(base64.StdEncoding.EncodeToString([]byte(user+".liner:"+netTestToken)))) {
				t.Fatal("credentials in logs")
			}
		}
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if !bytes.Contains(out, []byte("direct fingerprint changed")) || !bytes.Contains(out, []byte(`"relay_device":"desk"`)) || !bytes.Contains(out, []byte(`"parent":"mid.example.com"`)) {
			t.Fatal("missing relay attribution or fingerprint failure reason")
		}
		return
	}
	cert := httptest.NewTLSServer(nil)
	cert.Close()
	roots := x509.NewCertPool()
	roots.AddCert(cert.Certificate())
	x509.SetFallbackRoots(roots)
	rows := directRelayRows()
	leafRows := netDeviceHeader + "\ndb," + consoleDigest(netTestToken) + ",home,240.1.0.20,1,0,5432,,,0,,,,\n" + "desk," + consoleDigest(consoleDisabled) + ",default,240.128.0.10,0,1,,,,0,,,,\n"
	for _, mode := range []string{"two", "three", "yamux", "top-off", "mid-off", "leaf-off", "restart", "owner", "allow", "export", "revoke", "withdraw", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			top := startDirectRelayEntry(t, "net.example.com", rows, mode == "top-off")
			leaf := startDirectRelayEntry(t, "leaf.example.com", leafRows, mode == "leaf-off")
			db, _ := leaf.tunnel(t, nil, "http3", "db", ".liner:5432")
			mid := leaf
			var stopLeaf func()
			if mode != "two" {
				mid = startDirectRelayEntry(t, "mid.example.com", rows, mode == "mid-off")
				_, stopLeaf = mid.tunnel(t, leaf, "http3", "nas", "relay.liner:3129")
			}
			scheme := "http3"
			if mode == "yamux" || mode == "cancel" {
				scheme = "http2"
			}
			_, stopMid := top.tunnel(t, mid, scheme, "nas", "relay.liner:3129")
			via := (*top.State.learned.Load())["db"].registration
			if via == nil || (via.qconn == nil) != (scheme == "http2") {
				t.Fatal("wrong relay transport")
			}
			regs := []*netRegistration{via}
			if mid != leaf {
				regs = append(regs, (*mid.State.learned.Load())["db"].registration)
			}
			service, _ := leaf.State.services.Load("240.1.0.20:5432")
			regs = append(regs, service)
			// Count every ordinary stream at its opener, not UDP bytes (which
			// include QUIC MTU probes, ACKs and retransmissions even when idle).
			opens := make([]atomic.Int32, len(regs))
			for i, r := range regs {
				open := r.open
				r.open = func(ctx context.Context) (net.Conn, error) { opens[i].Add(1); return open(ctx) }
				// Publish the wrapper to Open via the atomic counter in acquire.
				r.streams.Add(0)
			}
			a := top.access(t)
			first := a.dial(t, relayForwardHost)
			if _, ok := first.(*http3Stream); !ok {
				t.Fatal("first stream not relayed")
			}
			io.WriteString(first, "first")
			directTestRead(t, first, "first")
			first.Close()
			if strings.HasSuffix(mode, "-off") {
				if mode != "top-off" {
					a.wait(t, relayForwardHost, backedOff)
				}
				a.dial(t, relayForwardHost).Close()
				if top.connects.Load() != 2 || (top.posts.Load() == 0) != (mode == "top-off") {
					t.Fatal("wrong fallback", top.posts.Load())
				}
				return
			}
			s := a.wait(t, relayForwardHost, func(s *http3Direct) bool { return connected(s) || backedOff(s) })
			if !connected(s) {
				t.Fatal("direct failed", top.posts.Load())
			}
			d := a.d
			d.directMu.Lock()
			s.renew.Stop()
			cfg := d.directTLS
			before := s.expires
			d.directMu.Unlock()
			fp := directFingerprint(s.conn.ConnectionState().TLS.PeerCertificates[0].Raw)
			renew := func() {
				d.renewDirect(s, cfg, fp, 3*time.Second)
				d.directMu.Lock()
				s.renew.Stop()
				d.directMu.Unlock()
			}
			waitDirectAccess(t, func() bool {
				for _, r := range regs {
					if r.streams.Load() != 0 {
						return false
					}
				}
				return true
			})
			starts := make([]int32, len(regs))
			for i := range regs {
				starts[i] = opens[i].Load()
				if starts[i] == 0 {
					t.Fatal("missing relay baseline", i)
				}
			}
			live := a.dial(t, relayForwardHost)
			if _, ok := live.(*http3DirectStream); !ok {
				t.Fatal("not direct")
			}
			payload := strings.Repeat("data", 32768)
			if _, err := io.WriteString(live, payload); err != nil {
				t.Fatal(err)
			}
			directTestRead(t, live, payload)
			for i, r := range regs {
				if n := opens[i].Load() - starts[i]; n != 0 || r.streams.Load() != 0 {
					t.Fatalf("entry %d carried data (%d new streams, %d active)", i, n, r.streams.Load())
				}
			}
			if top.connects.Load() != 1 || top.posts.Load() != 1 {
				t.Fatal("unexpected entry activity")
			}
			db.directMu.Lock()
			grant := db.directGrants[directFingerprint(cfg.Certificates[0].Certificate[0])]
			db.directMu.Unlock()
			if grant == nil || grant.name != "desk" || grant.parent == "" {
				t.Fatal("lost grant origin")
			}
			switch mode {
			case "three", "yamux":
				client := d.conn.Load()
				results := make(chan error, 8)
				for range cap(results) {
					go func() {
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
						defer cancel()
						out, err := d.requestDirect(ctx, client, s, cfg, AddrPortFromNetAddr(s.conn.LocalAddr()).Port(), false)
						if err == nil && (out.Fingerprint != fp || out.ExpiresIn != 90 || out.Addrs[0] != service.qconn.RemoteAddr().String()) {
							err = fmt.Errorf("wrong result: %+v", out)
						}
						results <- err
					}()
				}
				for range cap(results) {
					if err := <-results; err != nil {
						t.Fatal(err)
					}
				}
			case "restart":
				stopMid()
				stopLeaf()
				waitDirectAccess(t, func() bool { return len(*top.State.learned.Load()) == 0 })
				renew()
				if s.ctx.Err() != nil || s.expires != before || s.renewFailures != 1 {
					t.Fatal("lost direct grant during restart")
				}
				io.WriteString(live, "offline")
				directTestRead(t, live, "offline")
				mid = startDirectRelayEntry(t, "mid.example.com", rows, false)
				mid.tunnel(t, leaf, "http3", "nas", "relay.liner:3129")
				top.tunnel(t, mid, "http3", "nas", "relay.liner:3129")
			case "cancel":
				// Register a real replacement that reads the control frame but never replies.
				q, err := quic.DialAddr(t.Context(), "127.0.0.1:"+leaf.port, &tls.Config{ServerName: leaf.ServerName, NextProtos: []string{"h3"}}, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer q.CloseWithError(0, "")
				cc := (&http3.Transport{}).NewClientConn(q)
				req, _ := http.NewRequestWithContext(t.Context(), "CONNECT", "https://"+leaf.ServerName, nil)
				req.SetBasicAuth("db.liner", netTestToken)
				req.Header.Set("User-Agent", TunnelUserAgent)
				req.Header.Set("Location", HTTPTunnelReverseTCPPathPrefix+".liner/5432/")
				req.Header.Set("X-Liner-Direct", "1")
				resp, err := cc.RoundTrip(req)
				if err != nil || resp.StatusCode != 200 {
					t.Fatal("replacement failed", err)
				}
				defer resp.Body.Close()
				waitDirectAccess(t, func() bool {
					newR, _ := leaf.State.services.Load("240.1.0.20:5432")
					if newR == nil || newR == service {
						return false
					}
					regs[len(regs)-1] = newR
					return true
				})
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				result := directPost(ctx, d.conn.Load().client, strings.Replace(directTestBody, "nas.liner:22", relayForwardHost, 1))
				st, body := directAccept(t, ctx, q, HTTP3TunnelDirectFrame)
				var in netDirectGrant
				observed := fmt.Sprintf("127.0.0.1:%d", AddrPortFromNetAddr(d.conn.Load().conn.LocalAddr()).Port())
				if decodeConsole(strings.NewReader(body), &in) != nil || in.Parent != mid.ServerName || !slices.Equal(in.Addrs, []string{observed, "192.168.1.5:50000"}) {
					t.Fatal(body)
				}
				cancel()
				if got := <-result; got != nil {
					got.Body.Close()
					t.Fatal("unexpected response")
				}
				select {
				case <-st.Context().Done():
				case <-time.After(time.Second):
					t.Fatal("cancellation did not reach leaf")
				}
				for _, r := range regs {
					waitDirectAccess(t, func() bool { return r.streams.Load() == 0 })
				}
				return
			case "owner":
				other := startDirectRelayEntry(t, "other.example.com", leafRows, false)
				other.tunnel(t, nil, "http3", "db", ".liner:5432")
				top.tunnel(t, other, "http3", "box", "relay.liner:8123")
				netTestPublish(t, top.State, strings.Replace(rows, "db|cache", "cache", 1))
			case "allow":
				netTestPublish(t, top.State, strings.Replace(rows, "0,1,,*", "0,1,,nas", 1))
			case "export":
				top.holdAdvertisements.Store(true)
				mid.State.setExport("nas")
			case "withdraw":
				mid.State.setExport("nas")
				waitDirectAccess(t, func() bool { return len(*top.State.learned.Load()) == 0 })
				renew()
				if s.ctx.Err() != nil || s.renewFailures != 1 || s.expires != before {
					t.Fatal("route withdrawal changed grant")
				}
				io.WriteString(live, "drain")
				directTestRead(t, live, "drain")
				d.directMu.Lock()
				s.expires = time.Now()
				s.expiry.Reset(0)
				d.directMu.Unlock()
				waitDirectAccess(t, func() bool { return s.conn.Context().Err() != nil })
				return
			case "revoke":
				mid.holdAdvertisements.Store(true)
				netTestPublish(t, leaf.State, strings.Replace(leafRows, "1,0,5432", "0,1,", 1))
			}
			renew()
			switch mode {
			case "owner", "allow", "export", "revoke":
				if s.ctx.Err() == nil {
					t.Fatal("renewal retained old grant")
				}
				waitDirectAccess(t, func() bool { return s.conn.Context().Err() != nil })
				next := a.wait(t, relayForwardHost, backedOff)
				if (time.Until(next.retry) > time.Minute) != (mode != "owner") {
					t.Fatal("incorrect backoff", time.Until(next.retry))
				}
			default:
				if !s.expires.After(before) || s.renewFailures != 0 {
					t.Fatal("renewal failed")
				}
				io.WriteString(live, "renewed")
				directTestRead(t, live, "renewed")
			}
		})
	}
}

func TestNetRelayDirectControl(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := relayForwardConsole(t)
		s := h.State
		s.setExport("*")
		body := strings.Replace(directTestBody, "nas.liner:22", relayForwardHost, 1)
		consoleCheck(t, h, directRequest(body), 503)
		consoleAPI(t, h, "set", `{"name":"desk","allow":"nas"}`, 200)
		consoleCheck(t, h, directRequest(body), 404)
		consoleAPI(t, h, "set", `{"name":"desk","allow":"*"}`, 200)
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
		snap := s.snapshot.Load()
		src := snap.byAddr[snap.byName["desk"]]
		in := netRelayDirectRequest{"desk", relayForwardHost, netDirectPeer{directTestFP, []string{"127.0.0.1:1234"}}}
		node := &NetRelayHandler{State: s, parent: "other.example"}
		opens := 0
		r.open = func(context.Context) (net.Conn, error) {
			opens++
			c, p := net.Pipe()
			go node.handle(t.Context(), p)
			return c, nil
		}
		check := func(hops, want int) {
			t.Helper()
			_, status, why := s.relayDirect(t.Context(), snap, src, r, in, hops)
			synctest.Wait()
			if status != want || r.streams.Load() != 0 {
				t.Fatalf("hops %d: status %d want %d: %s, streams %d", hops, status, want, why, r.streams.Load())
			}
		}
		check(0, 404)
		check(8, 404)
		if opens != 8 {
			t.Fatal("loop escaped hop limit", opens)
		}
		s.setExport("nas")
		check(8, 404)
		if opens != 9 {
			t.Fatal("opened outside export")
		}
		s.setExport("*")
		for _, stage := range []string{"open", "write", "response", "slow body", "changed", "bad peer", "oversize", "expired"} {
			c, p := net.Pipe()
			proceed := make(chan struct{})
			r.open = func(context.Context) (net.Conn, error) {
				if stage == "open" {
					<-proceed
				}
				return c, nil
			}
			if stage != "open" && stage != "write" {
				go func() {
					req, err := http.ReadRequest(bufio.NewReader(p))
					if err != nil {
						t.Error(err)
						return
					}
					io.Copy(io.Discard, req.Body)
					if stage == "response" {
						return
					}
					reply := `{"fingerprint":"` + directNodeFP + `","addrs":["127.0.0.1:1111"],"expires_in":90}`
					switch stage {
					case "bad peer":
						reply = strings.Replace(reply, `1111"`, `1111","8.8.8.8:22"`, 1)
					case "oversize":
						reply += strings.Repeat(" ", 4096)
					case "expired":
						reply = strings.Replace(reply, "90}", "0}", 1)
					case "changed":
						s.mu.Lock()
						s.rebuildLearnedLocked("test")
						s.mu.Unlock()
					}
					fmt.Fprintf(p, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(reply))
					if stage != "slow body" {
						io.WriteString(p, reply)
					}
				}()
			}
			start := time.Now()
			want := 502
			if stage == "changed" {
				want = 503
			}
			check(8, want)
			close(proceed)
			synctest.Wait()
			if (stage == "open" || stage == "write" || stage == "response" || stage == "slow body") && time.Since(start) != 5*time.Second {
				t.Fatal("wrong timeout", stage, time.Since(start))
			}
			if _, err := p.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal("leaked stream", stage, err)
			}
			p.Close()
		}
	})
}
