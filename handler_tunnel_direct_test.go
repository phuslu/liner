package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/puzpuzpuz/xsync/v4"
	"github.com/quic-go/quic-go"
)

func directTestEntry(t *testing.T, h *TunnelHandler, want string) (context.Context, *quic.Conn, *QuicTunnelListener) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	peer := make(chan *quic.Conn, 1)
	addr := netTestHTTP3Server(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("X-Liner-Direct"); got != want {
			t.Errorf("X-Liner-Direct = %q, want %q", got, want)
		}
		name := h.Config.RemoteListen[0]
		if strings.HasPrefix(name, ".liner:") {
			name = "nas" + name
		}
		_, port, _ := net.SplitHostPort(name)
		w.Header().Set("X-Tunnel-Listen", "240.1.0.10:"+port)
		w.Header().Set("X-Tunnel-Name", name)
		w.Header().Set("X-Liner-Relay-Session", testRelaySession)
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		peer <- r.Context().Value(TLSClientHelloInfoContextKey).(*TLSClientInfo).ConnOps.QuicConn
		<-r.Context().Done()
	}))
	l, err := h.h3tunnel(ctx, "test", "http3://nas.liner@"+addr.String()+"?insecure=true") // test entry only, bypass Load
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	select {
	case q := <-peer:
		return ctx, q, l.(*TunnelListener).Listener.(*QuicTunnelListener)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	return nil, nil, nil
}

func TestTunnelDirectRegistration(t *testing.T) {
	for _, tc := range []struct {
		remote string
		port   uint16
		header string
	}{{".liner:22", 22, "1"}, {"nas.liner:22", 22, "1"}, {"exit.liner:3128", 3128, ""}, {"relay.liner:3129", 3129, ""}, {"127.0.0.1:22", 0, ""}} {
		t.Run(tc.remote, func(t *testing.T) {
			checkHTTP3Goroutines(t)
			h := &TunnelHandler{Config: TunnelConfig{RemoteListen: []string{tc.remote}}, netPort: tc.port, relaySession: testRelaySession}
			ctx, q, ln := directTestEntry(t, h, tc.header)
			port := ln.Addr().(*net.UDPAddr).Port
			st, err := q.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = st.Write([]byte(HTTP3TunnelOpenFrame)); err != nil {
				t.Fatal(err)
			}
			st.Close()
			c, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
			if ln.direct != nil || h.directTLS != nil {
				t.Fatal("old entry started direct listener")
			}
			for _, frame := range []string{"LQ", "????"} {
				bad := directTestStream(t, q, frame)
				bad.Close()
				if _, err := ln.Accept(); err == nil {
					t.Fatal("bad open was not rejected")
				}
			}
			if tc.header == "" {
				bad := directTestStream(t, q, HTTP3TunnelDirectFrame)
				bad.Close()
				if _, err := ln.Accept(); err == nil || ln.node != nil {
					t.Fatal("special or legacy port accepted direct frame")
				}
			}
			ln.Close()
			checkHTTP3UDPReleased(t, port)
		})
	}
}

func directTestNode(t *testing.T, port uint16) *TunnelHandler {
	t.Helper()
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { upstream.Close() })
	go func() {
		for {
			c, err := upstream.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(15 * time.Second))
				// Send a banner without waiting for input. Only return the trailer after FIN.
				io.WriteString(c, "hi")
				if _, err := io.Copy(c, c); err == nil {
					io.WriteString(c, "bye")
				}
			}()
		}
	}()
	h := &TunnelHandler{Config: TunnelConfig{RemoteListen: []string{fmt.Sprintf(".liner:%d", port)}, ProxyPass: upstream.Addr().String()}, netPort: port, LocalDialer: &net.Dialer{}}
	t.Cleanup(h.stopDirect)
	return h
}

func directTestSession(t *testing.T, h *TunnelHandler) (*quic.Conn, *QuicTunnelListener) {
	t.Helper()
	ctx, entry, ln := directTestEntry(t, h, "1")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go h.handle(ctx, c, h.Config.ProxyPass)
		}
	}()
	return entry, ln
}

func directTestStream(t *testing.T, q *quic.Conn, frame string) *quic.Stream {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	st, err := q.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	st.SetDeadline(deadline)
	if _, err := io.WriteString(st, frame); err != nil {
		t.Fatal(err)
	}
	return st
}

func directTestGrant(t *testing.T, entry *quic.Conn, client *tls.Config, ttl int) string {
	t.Helper()
	in := netDirectGrant{Name: "desk", ExpiresIn: ttl, netDirectPeer: netDirectPeer{Fingerprint: directFingerprint(client.Certificates[0].Certificate[0]), Addrs: []string{"127.0.0.1:12345"}}}
	st := directTestStream(t, entry, HTTP3TunnelDirectFrame)
	if err := json.NewEncoder(st).Encode(in); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	var out netDirectPeer
	if err := decodeConsole(st, &out); err != nil || !out.valid() {
		t.Fatalf("grant reply %+v: %v", out, err)
	}
	for _, addr := range out.Addrs {
		ap, err := netip.ParseAddrPort(addr)
		if err != nil || ap.Port() != AddrPortFromNetAddr(entry.RemoteAddr()).Port() || !ap.Addr().IsPrivate() && !publicIPv6.Contains(ap.Addr()) {
			t.Fatalf("bad address %s", addr)
		}
	}
	return out.Fingerprint
}

func directTestDial(t *testing.T, entry *quic.Conn, client *tls.Config, fp string, allow bool) *quic.Conn {
	t.Helper()
	cfg := client.Clone()
	cfg.InsecureSkipVerify = true
	if cfg.NextProtos == nil {
		cfg.NextProtos = []string{"liner-direct"}
	}
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if got := fmt.Sprintf("%x", sha256.Sum256(cs.PeerCertificates[0].Raw)); got != fp || cs.DidResume || cs.Version != tls.VersionTLS13 {
			return errors.New("wrong server identity or resumed handshake")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	q, err := quic.DialAddr(ctx, entry.RemoteAddr().String(), cfg, nil)
	if err != nil {
		if e, ok := errors.AsType[*quic.TransportError](err); !allow && ok && e.Remote {
			return nil
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { q.CloseWithError(0, "") })
	if !allow {
		// A TLS 1.3 client may finish before the server rejects its certificate.
		select {
		case <-q.Context().Done():
			if e, ok := errors.AsType[*quic.TransportError](context.Cause(q.Context())); !ok || !e.Remote {
				t.Fatalf("expected TLS rejection, got %v", context.Cause(q.Context()))
			}
		case <-ctx.Done():
			t.Fatal("unauthorized client stayed connected")
		}
	}
	return q
}

func directTestRead(t *testing.T, r io.Reader, want string) {
	t.Helper()
	b := make([]byte, len(want))
	if _, err := io.ReadFull(r, b); err != nil || string(b) != want {
		t.Fatalf("read %q, want %q: %v", b, want, err)
	}
}

func directTestEcho(t *testing.T, q *quic.Conn) *quic.Stream {
	t.Helper()
	st := directTestStream(t, q, HTTP3TunnelOpenFrame)
	directTestRead(t, st, "\x00hi")
	if _, err := io.WriteString(st, "ping"); err != nil {
		t.Fatal(err)
	}
	directTestRead(t, st, "ping")
	return st
}

func directTestClosed(t *testing.T, q *quic.Conn) {
	t.Helper()
	select {
	case <-q.Context().Done():
		err := context.Cause(q.Context())
		if e, ok := errors.AsType[*quic.ApplicationError](err); !ok || !e.Remote || e.ErrorCode != 0 {
			t.Fatalf("want remote CONNECTION_CLOSE(0), got %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("no CONNECTION_CLOSE in one second")
	}
}

func directTestReset(t *testing.T, st *quic.Stream) {
	t.Helper()
	b, err := io.ReadAll(st)
	if e, ok := errors.AsType[*quic.StreamError](err); !ok || !e.Remote || len(b) != 0 {
		t.Fatalf("expected reset without data, got %q %v", b, err)
	}
}

func TestTunnelDirectTLS(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	entry, _ := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	wrong := must(GenerateTLSConfig())
	fp := directTestGrant(t, entry, client, 90)
	directTestDial(t, entry, wrong, fp, false)
	directTestDial(t, entry, new(tls.Config), fp, false)
	badALPN := client.Clone()
	badALPN.NextProtos = []string{"h3"}
	directTestDial(t, entry, badALPN, fp, false)
	other := directTestNode(t, 23)
	second, _ := directTestSession(t, other)
	otherFP := directTestGrant(t, second, wrong, 90)
	if otherFP == fp {
		t.Fatal("service certificates shared")
	}
	directTestDial(t, second, client, otherFP, false)
	q := directTestDial(t, entry, client, fp, true)
	st := directTestStream(t, q, HTTP3TunnelDirectFrame)
	st.Close()
	directTestReset(t, st)
	st = directTestEcho(t, q)
	st.Close()
	if b, err := io.ReadAll(st); err != nil || len(b) != 0 {
		t.Fatalf("expected FIN: %q %v", b, err)
	}
	if !h.directTLS.SessionTicketsDisabled || q.ConnectionState().Used0RTT {
		t.Fatal("tickets or 0-RTT enabled")
	}
}

func TestTunnelDirectReconnect(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	entry, ln := directTestSession(t, h)
	port := ln.Addr().(*net.UDPAddr).Port
	client := must(GenerateTLSConfig())
	fp := directTestGrant(t, entry, client, 30)
	key := directFingerprint(client.Certificates[0].Certificate[0])
	q := directTestDial(t, entry, client, fp, true)
	st := directTestEcho(t, q)
	h.directMu.Lock()
	g := h.directGrants[key]
	old := g.expires
	timer := g.timer
	h.directMu.Unlock()
	entry.CloseWithError(0, "")
	ln.Close()
	next, nextLn := directTestSession(t, h)
	if nextLn.Addr().(*net.UDPAddr).Port == port {
		t.Fatal("old UDP socket not retained")
	}
	if directTestGrant(t, next, client, 90) != fp || directTestGrant(t, next, client, 1) != fp {
		t.Fatal("node certificate changed")
	}
	h.directMu.Lock()
	renewed := h.directGrants[key] == g && g.timer == timer && g.expires.After(old) && len(g.conns) == 1
	h.directMu.Unlock()
	if !renewed {
		t.Fatal("renewal replaced, shortened or lost the old grant")
	}
	io.WriteString(st, "pong")
	directTestRead(t, st, "pong")
	st.Close()
	directTestEcho(t, q)
	q.CloseWithError(0, "")
	checkHTTP3UDPReleased(t, port)
	fresh := directTestDial(t, next, client, fp, true)
	directTestEcho(t, fresh)
}

func TestTunnelDirectExpiry(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	entry, _ := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	before := time.Now()
	fp := directTestGrant(t, entry, client, 9999999)
	after := time.Now()
	key := directFingerprint(client.Certificates[0].Certificate[0])
	q := directTestDial(t, entry, client, fp, true)
	st := directTestEcho(t, q)
	second := directTestDial(t, entry, client, fp, true)
	directTestEcho(t, second)
	h.directMu.Lock()
	g := h.directGrants[key]
	expires := g.expires
	// Advance this grant to its deadline without waiting 90 seconds on real UDP.
	g.expires = time.Now()
	g.timer.Reset(0)
	h.directMu.Unlock()
	if expires.Before(before.Add(90*time.Second)) || expires.After(after.Add(90*time.Second)) {
		t.Fatal("wrong grant TTL", expires.Sub(before))
	}
	directTestClosed(t, q)
	directTestClosed(t, second)
	if b, err := io.ReadAll(st); err == nil || len(b) != 0 {
		t.Fatalf("stream survived expiry: %q %v", b, err)
	}
	h.directMu.Lock()
	_, live := h.directGrants[key]
	h.directMu.Unlock()
	if live || g.timer.Stop() {
		t.Fatal("stale grant or timer")
	}
	directTestDial(t, entry, client, fp, false)
}

// Hold the client-to-service copy until the access dial returns. This lets the
// other copy see the service's FIN before the first read from the client.
type directDelayedReadFrom struct {
	*net.TCPConn
	ready <-chan struct{}
}

func (c directDelayedReadFrom) ReadFrom(r io.Reader) (int64, error) {
	<-c.ready
	return c.TCPConn.ReadFrom(r)
}

func TestTunnelDirectImmediateClose(t *testing.T) {
	ln := must(net.Listen("tcp4", "127.0.0.1:0"))
	defer ln.Close()
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			c.Close()
		}
	}()
	ready := make(chan struct{})
	var calls atomic.Int32
	a := newDirectAccess(t, true, nil, tunTestDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		n := calls.Add(1)
		if n == 1 { // Prime direct access using the normal entry service.
			return new(net.Dialer).DialContext(ctx, network, addr)
		}
		c, err := new(net.Dialer).DialContext(ctx, network, ln.Addr().String())
		if err == nil && n == 2 {
			return directDelayedReadFrom{c.(*net.TCPConn), ready}, nil
		}
		return c, err
	}))
	a.dial(t, accessTarget).Close()
	a.wait(t, accessTarget, connected)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for i := range 20 {
		c, err := a.d.DialContext(ctx, "tcp", accessTarget)
		if i == 0 {
			close(ready)
		}
		if err != nil {
			t.Fatal(err)
		}
		c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		n, err := c.Read(b[:])
		c.Close()
		if n != 0 || err != io.EOF || a.connects.Load() != 1 || accepted.Load() != int32(i+1) {
			t.Fatalf("round %d: read %d, %v; entry CONNECTs %d, service accepts %d", i+1, n, err, a.connects.Load(), accepted.Load())
		}
	}
}

func TestTunnelDirectDialFallback(t *testing.T) {
	var calls atomic.Int32
	a := newDirectAccess(t, true, nil, tunTestDialer(func(ctx context.Context, network, addr string) (net.Conn, error) {
		if calls.Add(1) == 2 {
			return nil, net.ErrClosed
		}
		return new(net.Dialer).DialContext(ctx, network, addr)
	}))
	a.dial(t, accessTarget).Close()
	a.wait(t, accessTarget, connected)
	c := a.dial(t, accessTarget)
	defer c.Close()
	if _, ok := c.(*http3Stream); !ok || a.connects.Load() != 2 || calls.Load() != 3 {
		t.Fatalf("expected one fallback: %T, CONNECTs %d, dials %d", c, a.connects.Load(), calls.Load())
	}
}

func TestTunnelDirectConfirmFailure(t *testing.T) {
	checkHTTP3Goroutines(t)
	ctx, entry, _ := directTestEntry(t, directTestNode(t, 22), "1")
	stream := must(entry.OpenStreamSync(ctx))
	// Fail just the ACK write, after the local dial has succeeded.
	stream.SetWriteDeadline(time.Now().Add(-time.Second))
	c := &directStreamConn{QuicStreamConn: &QuicStreamConn{stream: stream, conn: entry}}
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()
	d := directLocalDialer{tunTestDialer(func(context.Context, string, string) (net.Conn, error) {
		return local, nil
	}), c}
	if conn, err := d.DialContext(ctx, "tcp", "local"); conn != nil || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected confirmation error, got %v, %v", conn, err)
	}
	if err := peer.SetDeadline(time.Time{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("local connection still open: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestTunnelDirectDialFailure(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	h.Config.ProxyPass = "127.0.0.1:0"
	entry, _ := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	fp := directTestGrant(t, entry, client, 90)
	q := directTestDial(t, entry, client, fp, true)
	st := directTestStream(t, q, HTTP3TunnelOpenFrame)
	directTestReset(t, st)
}

func TestTunnelDirectControl(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	entry, _ := directTestSession(t, h)
	const body = `{"name":"desk","fingerprint":"` + directTestFP + `","addrs":["127.0.0.1:12345"],"expires_in":90}`
	// An unfinished control request must not block ordinary opens.
	start := time.Now()
	stuck := directTestStream(t, entry, HTTP3TunnelDirectFrame+body)
	checkOrdinary := func() {
		t.Helper()
		ordinary := directTestStream(t, entry, HTTP3TunnelOpenFrame)
		directTestRead(t, ordinary, "hi")
		ordinary.Close()
		if stuck.Context().Err() != nil {
			t.Fatal("ordinary open only completed after direct request was reset")
		}
	}
	checkOrdinary()
	for _, bad := range []string{"{", body + "{}", body + strings.Repeat(" ", 4097-len(body)), strings.Replace(body, "desk", "exit", 1), strings.Replace(body, "90}", "0}", 1), strings.Replace(body, directTestFP, strings.ToUpper(directTestFP), 1), strings.Replace(body, `"name"`, `"unknown"`, 1), strings.Replace(body, `["127.0.0.1:12345"]`, "null", 1), strings.Replace(body, `["127.0.0.1:12345"]`, "[]", 1)} {
		st := directTestStream(t, entry, HTTP3TunnelDirectFrame+bad)
		st.Close()
		directTestReset(t, st)
	}
	for _, addr := range []string{"bad", "example.com:80", "0.0.0.0:42", "[::]:42", "127.0.0.1:0", "[::ffff:10.0.0.1]:42", "[fd00::1%en0]:42", "169.254.0.1:42", "224.0.0.1:42", `127.0.0.1:42","8.8.8.8:53`, `127.0.0.1:42","127.0.0.1:42`, `127.0.0.1:42` + strings.Repeat(`","10.1.1.1:42`, 9)} {
		st := directTestStream(t, entry, HTTP3TunnelDirectFrame+strings.Replace(body, "127.0.0.1:12345", addr, 1))
		st.Close()
		directTestReset(t, st)
	}
	if stuck.Context().Err() != nil {
		t.Fatal("unfinished control stream reset while handling malformed requests")
	}
	checkOrdinary()
	h.directMu.Lock()
	n := len(h.directGrants)
	h.directMu.Unlock()
	if n != 0 {
		t.Fatal("bad control installed a grant")
	}
	st := directTestStream(t, entry, HTTP3TunnelDirectFrame+body+strings.Repeat(" ", 4096-len(body)))
	st.Close()
	var reply netDirectPeer
	if err := decodeConsole(st, &reply); err != nil || !reply.valid() {
		t.Fatalf("invalid boundary reply: %+v %v", reply, err)
	}
	slow := directTestStream(t, entry, HTTP3TunnelOpenFrame[:2])
	sent := time.Now()
	directTestReset(t, stuck)
	stuck.CancelWrite(0)
	if d := time.Since(start); d < 4900*time.Millisecond {
		t.Fatal("wrong control timeout", d)
	}
	time.Sleep(time.Until(sent.Add(5200 * time.Millisecond)))
	if _, err := io.WriteString(slow, HTTP3TunnelOpenFrame[2:]); err != nil {
		t.Fatal(err)
	}
	directTestRead(t, slow, "hi")
	slow.Close()
}

func TestTunnelDirectTimers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(TunnelHandler)
		defer h.stopDirect()
		in := netDirectGrant{Name: "desk", ExpiresIn: 90, netDirectPeer: netDirectPeer{Fingerprint: directTestFP}}
		add := func() *tunnelDirectGrant {
			t.Helper()
			g, err := h.authorizeDirect(t.Context(), in, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			return g
		}
		count := func() int { h.directMu.Lock(); defer h.directMu.Unlock(); return len(h.directGrants) }
		lookup := func() *tunnelDirectGrant {
			h.directMu.Lock()
			defer h.directMu.Unlock()
			return h.directGrants[directTestFP]
		}
		received := time.Now()
		time.Sleep(2 * time.Second)
		g, err := h.authorizeDirect(t.Context(), in, received)
		if err != nil || g.expires != received.Add(90*time.Second) {
			t.Fatal("setup extended grant", err)
		}
		timer := g.timer
		time.Sleep(87 * time.Second)
		if add() != g || g.timer != timer {
			t.Fatal("renewal replaced timer")
		}
		time.Sleep(89 * time.Second)
		synctest.Wait()
		if lookup() != g {
			t.Fatal("early expiry after renewal")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if count() != 0 || timer.Stop() {
			t.Fatal("did not expire at 90s")
		}
		old := add()
		h.directMu.Lock()
		time.Sleep(90 * time.Second)
		h.directMu.Unlock()
		// Either the queued callback or the new grant can acquire the lock first.
		next := add()
		synctest.Wait()
		if next == old || lookup() != next || old.timer.Stop() {
			t.Fatal("stale callback damaged replacement")
		}
		in.Name = "other"
		if _, err := h.authorizeDirect(t.Context(), in, time.Now()); err == nil || next.name != "desk" {
			t.Fatal("renamed client on renewal")
		}
		for i := range 1023 {
			in.Fingerprint = fmt.Sprintf("%064x", i)
			add()
		}
		in.Fingerprint = directNodeFP
		if _, err := h.authorizeDirect(t.Context(), in, time.Now()); err == nil || count() != 1024 {
			t.Fatal("grant limit not enforced")
		}
		time.Sleep(90 * time.Second)
		synctest.Wait()
		if count() != 0 {
			t.Fatal("expired entries not reclaimed")
		}
		last := add()
		h.stopDirect()
		if count() != 0 || last.timer.Stop() {
			t.Fatal("timer survived shutdown")
		}
	})
}

func TestTunnelDirectCandidates(t *testing.T) {
	for _, flags := range []net.Flags{0, net.FlagUp | net.FlagLoopback, net.FlagUp | net.FlagPointToPoint | net.FlagBroadcast} {
		if directInterface(net.Interface{Flags: flags}, false) {
			t.Fatal("unsafe interface", flags)
		}
	}
	if !directInterface(net.Interface{Flags: net.FlagUp | net.FlagBroadcast}, false) {
		t.Fatal("ethernet filtered")
	}
	ip := netip.MustParseAddr
	v4, v6 := ip("192.168.0.3"), ip("2001:db8::3")
	var bridges []netip.Addr
	for i := range 10 {
		bridges = append(bridges, ip(fmt.Sprintf("172.16.%d.1", i)))
	}
	def := []netip.Addr{ip("2001:db8::1"), ip("2001:db8::2"), ip("fd00::1"), v4, v6, ip("127.0.0.1"), ip("fe80::1"), ip("2002::1"), ip("8.8.8.8")}
	got := directCandidates(1234, v4, v6, def, bridges)
	want := []string{"192.168.0.3:1234", "[2001:db8::3]:1234", "[2001:db8::1]:1234", "[fd00::1]:1234", "172.16.0.1:1234", "172.16.1.1:1234", "172.16.2.1:1234", "172.16.3.1:1234"}
	if !slices.Equal(got, want) {
		t.Fatalf("candidates %v", got)
	}
	if got := directCandidates(1234, v4, v6, nil, nil); got == nil || len(got) != 0 {
		t.Fatalf("filtered default interface leaked: %v", got)
	}
}

func TestTunnelDirectWindowsRules(t *testing.T) {
	for _, name := range []string{
		"vEthernet (WSL)", "vEthernet (WSL (Hyper-V firewall))", "vEthernet (Default Switch)",
		"vEthernet (nat)", "vEthernet (DockerNAT)", "VMware Network Adapter VMnet8", "VirtualBox Host-Only Ethernet Adapter #2",
	} {
		if !windowsDirectInternal(name) {
			t.Errorf("missed internal adapter %q", name)
		}
	}
	for _, name := range []string{"Ethernet", "vEthernet (External)", "vEthernet (LAN)", "vEthernet (Internal)", "vEthernet (WSL LAN)", "vEthernet (nat2)", "VMware LAN", "VirtualBox Bridged"} {
		if windowsDirectInternal(name) {
			t.Errorf("excluded possible LAN %q", name)
		}
	}
	for _, primary := range []bool{false, true} {
		if windowsDirectType(net.FlagPointToPoint, primary, 23, 3) != primary {
			t.Errorf("PPP primary=%t", primary)
		}
		if windowsDirectType(0, primary, 53, 2) || windowsDirectType(net.FlagPointToPoint, primary, 131, 0) || windowsDirectType(0, primary, 0, 3) {
			t.Errorf("accepted Wintun or non-PPP point-to-point link, primary=%t", primary)
		}
		if !windowsDirectType(0, primary, 0, 0) {
			t.Error("unknown adapter filtered")
		}
	}
}

func TestTunnelDirectDarwinInterfaces(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("macOS interface names")
	}
	ifi := net.Interface{Flags: net.FlagUp | net.FlagBroadcast}
	for _, name := range []string{"bridge100", "bridge101", "vmnet1", "vboxnet0", "vnic12"} {
		ifi.Name = name
		if directInterface(ifi, false) || !directInterface(ifi, true) {
			t.Errorf("virtual adapter default exception: %s", name)
		}
	}
	for _, name := range []string{"en0", "bridge0", "bridge99", "vnic", "vnicX", "vmnet1a", "vboxnet-lan"} {
		ifi.Name = name
		if !directInterface(ifi, false) {
			t.Errorf("excluded possible LAN: %s", name)
		}
	}
	ifi.Flags = net.FlagUp | net.FlagPointToPoint
	for _, name := range []string{"ppp0", "ppp12", "ppp", "ppp0a", "utun0", "wg0"} {
		ifi.Name = name
		if directInterface(ifi, false) || directInterface(ifi, true) != (name == "ppp0" || name == "ppp12") {
			t.Errorf("unexpected PPP classification: %s", name)
		}
	}
}

func TestTunnelDirectSIGTERM(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("cannot send SIGTERM on Windows")
	}
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	s := netTestState(t)
	handler := netTestServer(s)
	// Start labeling after the entry's process-wide UserAgentMap worker.
	checkHTTP3Goroutines(t)
	cfg := newNetConfig(t)
	handler.TunnelHandler.(*NetTunnelHandler).Config = cfg.Https[0]
	addr := netTestHTTP3Server(t, handler)
	_, port, _ := net.SplitHostPort(addr.String())
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, must(os.Executable()), "-test.run=^TestMainTunnelSIGTERM$")
	cmd.Dir = t.TempDir()
	cmd.Env = append(os.Environ(), "LINER_TEST_TUNNEL_MAIN=1", "LINER_UI_NOTIFY=0", "ENV=", "LINER_LOG_TO_STDERR=0", "GODEBUG="+os.Getenv("GODEBUG")+",x509usefallbackroots=1", "GORACE="+os.Getenv("GORACE")+" atexit_sleep_ms=0")
	// File logging registers 02-close-data-logger after the tunnel exit hook.
	cmd.Stdin = strings.NewReader(fmt.Sprintf(`
global: {disable_geosite: true, log_dir: '.'}
cron: [{spec: '@every 1h'}]
dialer: {edge: 'http3://nas.liner:%s@net.example.com:%s?resolve=127.0.0.1'}
tunnel: [{dialer: edge, remote_listen: ['.liner:22'], proxy_pass: '%s'}]
`, netTestToken, port, upstream.Addr()))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	logs := func() string { b, _ := os.ReadFile(filepath.Join(cmd.Dir, "-.log")); return string(b) }
	defer func() {
		if cmd.ProcessState == nil {
			cancel()
			cmd.Wait()
		}
		if t.Failed() {
			out, _ := os.ReadFile(filepath.Join(cmd.Dir, "-.error.log"))
			t.Log(strings.ReplaceAll(logs()+string(out), netTestToken, "[redacted]"))
		}
	}()
	for !strings.Contains(logs(), mainSignalReady) {
		if ctx.Err() != nil {
			t.Fatal("process not ready")
		}
		time.Sleep(10 * time.Millisecond)
	}
	r := netTestWaitOnline(t, s)
	if !r.direct {
		t.Fatal("entry did not negotiate direct")
	}
	client := must(GenerateTLSConfig())
	snap := s.snapshot.Load()
	peer := netDirectPeer{Fingerprint: directFingerprint(client.Certificates[0].Certificate[0]), Addrs: []string{"127.0.0.1:12345"}}
	result, status, reason := s.grantDirect(ctx, snap, r, snap.byAddr[snap.byName["desk"]], netDirectGrant{Name: "desk", netDirectPeer: peer})
	if status != 200 || result.ExpiresIn != 90 || result.Addrs[0] != r.qconn.RemoteAddr().String() {
		t.Fatalf("D2 grant: %+v %d %s", result, status, reason)
	}
	q := directTestDial(t, r.qconn, client, result.Fingerprint, true)
	st := directTestStream(t, q, HTTP3TunnelOpenFrame)
	directTestRead(t, st, "\x00")
	upstream.(*net.TCPListener).SetDeadline(time.Now().Add(3 * time.Second))
	blocked, err := upstream.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer blocked.Close()
	if err := blocked.(*net.TCPConn).SetReadBuffer(4096); err != nil {
		t.Fatal(err)
	}
	blockedWrite := directTestFill(t, st)
	// Install an unrelated grant with no direct connection, and leave another
	// control stream hanging. Neither may participate in exit waiting.
	peer.Fingerprint = directTestFP
	var probe *net.UDPConn
	for _, a := range directAddresses(1) {
		ap := netip.MustParseAddrPort(a)
		if !ap.Addr().Is4() || !directRoute(ap) {
			continue
		}
		probe, err = net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(ap.Addr(), 0)))
		if err != nil {
			t.Fatal(err)
		}
		defer probe.Close()
		peer.Addrs = []string{probe.LocalAddr().String()}
		break
	}
	if _, status, reason := s.grantDirect(ctx, snap, r, snap.byAddr[snap.byName["desk"]], netDirectGrant{Name: "desk", netDirectPeer: peer}); status != 200 {
		t.Fatal(status, reason)
	}
	if probe != nil {
		probe.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [32]byte
		if n, src, err := probe.ReadFromUDP(b[:]); err != nil || n == 0 || b[0]&0xc0 != 0 || src.Port != r.qconn.RemoteAddr().(*net.UDPAddr).Port {
			t.Fatalf("probe before shutdown: %v %v", src, err)
		}
		t.Log("received probe before shutdown")
	}
	directTestStream(t, r.qconn, HTTP3TunnelDirectFrame+"{")
	start := time.Now()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	directTestClosed(t, q)
	if err := <-blockedWrite; err == nil {
		t.Fatal("write not interrupted")
	}
	for !strings.Contains(logs(), "91-wait-net-tunnels") {
		if time.Since(start) >= time.Second {
			t.Fatal("91 did not finish within one second")
		}
		time.Sleep(time.Millisecond)
	}
	if d := time.Since(start); d >= time.Second {
		t.Fatal("91 took", d)
	} else {
		t.Log("91 completed in", d)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	output := logs()
	if strings.Index(output, "02-close-data-logger") <= strings.Index(output, "91-wait-net-tunnels") || !strings.Contains(output, "liner exited.") || strings.Contains(output, "deadline exceeded") || strings.Contains(output, "direct shutdown timeout") {
		t.Fatal("exit hook failure")
	}
	remote := fmt.Sprintf(`"remote_addr":"127.0.0.1:%d"`, q.LocalAddr().(*net.UDPAddr).Port)
	for _, text := range []string{"tunnel direct connected", "tunnel direct disconnected", "tunnel handler connect local addr"} {
		found := false
		for line := range strings.Lines(output) {
			if strings.Contains(line, text) && strings.Contains(line, remote) {
				found = !strings.Contains(text, "direct") || strings.Contains(line, `"device":"desk"`)
				break
			}
		}
		if !found {
			t.Fatalf("missing log: %q for %s", text, remote)
		}
	}
	if strings.Contains(output, netTestToken) {
		t.Fatal("credential in output")
	}
}

func directTestFill(t *testing.T, st *quic.Stream) <-chan error {
	t.Helper()
	var written atomic.Int64
	done := make(chan error, 1)
	go func() {
		b := make([]byte, 64<<10)
		for {
			n, err := st.Write(b)
			written.Add(int64(n))
			if err != nil {
				done <- err
				return
			}
		}
	}()
	for {
		n := written.Load()
		select {
		case err := <-done:
			t.Fatal("write ended before shutdown", err)
		case <-time.After(150 * time.Millisecond):
		}
		if n > 0 && written.Load() == n {
			t.Log("writer stalled after", n, "bytes")
			return done
		}
	}
}

func TestTunnelDirectShutdownLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := new(TunnelHandler)
		// Simulate transport teardown that can't finish in the exit budget.
		h.directWG.Go(func() { time.Sleep(2 * time.Second) })
		defer h.directWG.Wait()
		start := time.Now()
		h.stopDirect()
		if d := time.Since(start); d != 500*time.Millisecond {
			t.Fatal("wrong direct shutdown limit", d)
		}
		if _, err := h.authorizeDirect(t.Context(), netDirectGrant{ExpiresIn: 90}, time.Now()); !errors.Is(err, net.ErrClosed) {
			t.Fatal("accepted grant during shutdown")
		}
	})
}

func TestTunnelDirectBlockedLocal(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	local, peer := net.Pipe()
	defer peer.Close()
	h.LocalDialer = tunTestDialer(func(context.Context, string, string) (net.Conn, error) { return local, nil })
	entry, ln := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	fp := directTestGrant(t, entry, client, 90)
	q := directTestDial(t, entry, client, fp, true)
	st := directTestStream(t, q, HTTP3TunnelOpenFrame)
	directTestRead(t, st, "\x00")
	done := directTestFill(t, st)
	port := ln.Addr().(*net.UDPAddr).Port
	ln.Close()
	h.stopDirect()
	directTestClosed(t, q)
	if err := <-done; err == nil {
		t.Fatal("write not interrupted")
	}
	checkHTTP3UDPReleased(t, port)
}

func TestTunnelDirectLateRenewal(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	entry, _ := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	fp := directTestGrant(t, entry, client, 90)
	key := directFingerprint(client.Certificates[0].Certificate[0])
	q := directTestDial(t, entry, client, fp, true)
	directTestEcho(t, q)
	// Stall the expiry callback. Stream and handshake checks must use the
	// deadline even while the old grant is still in the table.
	h.directMu.Lock()
	g := h.directGrants[key]
	g.expires = time.Now()
	h.directMu.Unlock()
	directTestReset(t, directTestStream(t, q, HTTP3TunnelOpenFrame))
	directTestDial(t, entry, client, fp, false)
	directTestGrant(t, entry, client, 90)
	directTestClosed(t, q)
	fresh := directTestDial(t, entry, client, fp, true)
	directTestEcho(t, fresh)
	h.directMu.Lock()
	defer h.directMu.Unlock()
	if next := h.directGrants[key]; next == nil || next == g || len(next.conns) != 1 || g.timer.Stop() {
		t.Fatal("late renewal revived an expired generation")
	}
}

func TestTunnelDirectMemory(t *testing.T) {
	checkHTTP3Goroutines(t)
	h := directTestNode(t, 22)
	ml := &MemoryListener{Address: "240.0.0.1:80"}
	defer ml.Close()
	h.Config.ProxyPass = ml.Address
	h.Config.IdleTimeout = -1 // Isolate service deadlines from the tunnel's per-second idle refresh.
	h.MemoryListeners = xsync.NewMap[string, *MemoryListener]()
	h.MemoryListeners.Store(ml.Address, ml)
	entry, _ := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	fp := directTestGrant(t, entry, client, 90)
	q := directTestDial(t, entry, client, fp, true)
	defer time.AfterFunc(10*time.Second, func() { ml.Close() }).Stop()

	check := func(st *quic.Stream) {
		t.Helper()
		if b, err := io.ReadAll(st); err != nil || string(b) != "\x00" {
			t.Errorf("want one ACK then FIN, got %q, %v", b, err)
		}
		st.Close()
	}
	st := directTestStream(t, q, HTTP3TunnelOpenFrame)
	must(ml.Accept()).Close()
	check(st)

	st = directTestStream(t, q, HTTP3TunnelOpenFrame)
	late := must(ml.Accept())
	if err := late.SetWriteDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := late.Write([]byte("late")); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("service write deadline ignored: %v", err)
	}
	late.Close()
	check(st)

	st = directTestStream(t, q, HTTP3TunnelOpenFrame)
	banner := must(ml.Accept())
	if _, err := io.WriteString(banner, "server first"); err != nil {
		t.Fatal(err)
	}
	banner.Close()
	directTestRead(t, st, "\x00server first")
	st.Close()

	// Both directions can start at once. A second ACK would corrupt the
	// banner or leave an extra byte before FIN.
	st = directTestStream(t, q, HTTP3TunnelOpenFrame)
	c := must(ml.Accept())
	defer c.Close()
	done := make(chan error, 1)
	go func() {
		var b [4]byte
		_, err := io.ReadFull(c, b[:])
		if err == nil && string(b[:]) != "ping" {
			err = fmt.Errorf("unexpected data %q", b)
		}
		done <- err
	}()
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	directTestRead(t, st, "\x00hello")
	if _, err := io.WriteString(st, "ping"); err != nil {
		t.Fatal(err)
	}
	st.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c.Close()
	if b, err := io.ReadAll(st); err != nil || len(b) != 0 {
		t.Fatalf("expected FIN: %q %v", b, err)
	}
	// A successful enqueue confirms even before the service accepts.
	st = directTestStream(t, q, HTTP3TunnelOpenFrame)
	directTestRead(t, st, "\x00")
	must(ml.Accept()).Close()
	st.Close()
	ml.Close()
	check(directTestStream(t, q, HTTP3TunnelOpenFrame))
}

func TestTunnelDirectPunch(t *testing.T) {
	checkHTTP3Goroutines(t)
	var local netip.Addr
	for _, a := range directAddresses(1) {
		ap := netip.MustParseAddrPort(a)
		if ap.Addr().Is4() && directRoute(ap) {
			local = ap.Addr()
			break
		}
	}
	if !local.IsValid() {
		t.Skip("no routable private local IPv4 interface")
	}
	pc, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	h := directTestNode(t, 22)
	entry, _ := directTestSession(t, h)
	client := must(GenerateTLSConfig())
	grant := netDirectGrant{Name: "desk", ExpiresIn: 90, netDirectPeer: netDirectPeer{Fingerprint: directFingerprint(client.Certificates[0].Certificate[0]), Addrs: []string{pc.LocalAddr().String()}}}
	st := directTestStream(t, entry, HTTP3TunnelDirectFrame)
	if err := json.NewEncoder(st).Encode(grant); err != nil {
		t.Fatal(err)
	}
	st.Close()
	var reply netDirectPeer
	if err := decodeConsole(st, &reply); err != nil {
		t.Fatal(err)
	}
	pc.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [32]byte
	for range 2 {
		n, src, err := pc.ReadFromUDP(b[:])
		if err != nil || n == 0 || n == len(b) || b[0]&0xc0 != 0 || src.Port != entry.RemoteAddr().(*net.UDPAddr).Port {
			t.Fatalf("invalid probe %x from %v: %v", b[:n], src, err)
		}
	}
	q := directTestDial(t, entry, client, reply.Fingerprint, true)
	// The echo ACK is sent only after the server has registered the connection.
	directTestEcho(t, q)
	// Discard packets that had already passed the send-side check at registration.
	pc.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	for {
		_, _, err := pc.ReadFromUDP(b[:])
		if errors.Is(err, os.ErrDeadlineExceeded) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	pc.SetReadDeadline(time.Now().Add(1300 * time.Millisecond))
	if _, _, err := pc.ReadFromUDP(b[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("continued probing a connected peer: %v", err)
	}
}
