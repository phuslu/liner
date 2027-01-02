package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const directTestFP = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
const directTestBody = `{"target":"nas.liner:22","fingerprint":"` + directTestFP + `","addrs":["192.168.1.5:50000"]}`

func directRequest(body string) *http.Request {
	r := consoleRequest("direct", body, "")
	r.Proto, r.ProtoMajor, r.ProtoMinor = "HTTP/3.0", 3, 0
	r.SetBasicAuth("desk.liner", netTestToken)
	return r
}

func directHiddenCheck(t *testing.T, h *HTTPWebConsoleHandler) func(*http.Request) {
	t.Helper()
	missing := directRequest(directTestBody)
	missing.URL.Path = "/console/api/missing"
	missing.RequestURI = missing.URL.Path
	hidden := serveConsole(h, missing)
	if hidden.Code != 404 || hidden.Result().Header.Get("Cache-Control") != "no-store" {
		t.Fatal("unexpected default console response")
	}
	return func(req *http.Request) {
		t.Helper()
		w := serveConsole(h, req)
		if w.Code != 404 || !reflect.DeepEqual(w.Result().Header, hidden.Result().Header) || !bytes.Equal(w.Body.Bytes(), hidden.Body.Bytes()) {
			t.Fatalf("distinguishable failure: %d %v %q", w.Code, w.Result().Header, w.Body.String())
		}
	}
}

func TestConsoleDirect(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24"}
	writeNetFile(t, c.DeviceTable, netTestRows())
	h := testConsole(t, cfg)
	checkHidden := directHiddenCheck(t, h)
	var logs bytes.Buffer
	prev := log.DefaultLogger
	log.DefaultLogger = log.Logger{Level: log.InfoLevel, Writer: log.IOWriter{Writer: &logs}}
	defer func() { log.DefaultLogger = prev }()
	c.Direct = new(false)
	checkHidden(directRequest(directTestBody))
	req := directRequest(directTestBody)
	req.TLS.HandshakeComplete = false
	checkHidden(req)
	c.Direct = nil
	consoleCheck(t, h, req, 425)
	req = directRequest(directTestBody)
	req.Header.Set("Origin", "https://other.example")
	consoleCheck(t, h, req, 403)
	req = directRequest(directTestBody)
	req.ProtoMajor = 2
	checkHidden(req)
	if logs.Len() != 0 {
		t.Errorf("unexpected logs before authentication: %s", logs.String())
	}
	req = directRequest(directTestBody)
	req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
	req.Header.Del("Authorization")
	consoleCheck(t, h, req, 401)
	req = directRequest(directTestBody)
	req.Header.Add("Authorization", req.Header.Get("Authorization"))
	consoleCheck(t, h, req, 401)
	req = directRequest(directTestBody)
	req.SetBasicAuth("desk.liner", consoleDisabled)
	consoleCheck(t, h, req, 401)
	req.Header.Set("Authorization", "Bearer "+consoleAdminToken)
	consoleCheck(t, h, req, 401)
	req = directRequest(directTestBody)
	req.Method = "GET"
	checkHidden(req)
	for _, body := range []string{"{", directTestBody + "{}", directTestBody + strings.Repeat(" ", 4097-len(directTestBody)),
		strings.Replace(directTestBody, directTestFP, strings.ToUpper(directTestFP), 1),
		strings.Replace(directTestBody, directTestFP, directTestFP[:63], 1),
		strings.Replace(directTestBody, directTestFP, strings.Repeat("g", 64), 1),
		strings.Replace(directTestBody, `"addrs"`, `"unexpected"`, 1),
		strings.Replace(directTestBody, `["192.168.1.5:50000"]`, `null`, 1),
		strings.Replace(directTestBody, `["192.168.1.5:50000"]`, `["","","","","","","","",""]`, 1),
	} {
		consoleCheck(t, h, directRequest(body), 400)
	}
	for _, target := range []string{"bad", "nas.liner:0", "nas.liner:65536"} {
		consoleCheck(t, h, directRequest(strings.Replace(directTestBody, "nas.liner:22", target, 1)), 400)
	}
	for _, target := range []string{"unknown.liner:22", "nas.liner:1234", "240.1.0.19:22", "10.201.0.10:23", "desk.liner:22"} {
		checkHidden(directRequest(strings.Replace(directTestBody, "nas.liner:22", target, 1)))
	}
	for _, target := range []string{"NAS.LINER.:022", "240.1.0.10:22", "10.201.0.10:22"} {
		body := strings.Replace(directTestBody, "nas.liner:22", target, 1)
		if got := consoleCheck(t, h, directRequest(body), 503); strings.Contains(got, "offline") || strings.Contains(got, target) {
			t.Fatal("disclosed offline details", got)
		}
		if w := relayForwardRequest(&NetForwardHandler{State: h.State}, target); w.Code != 404 {
			t.Fatal("offline CONNECT changed", w.Code)
		}
	}
	netTestPublish(t, h.State, strings.Replace(netTestRows(), ",,*\n", ",,box\n", 1))
	checkHidden(directRequest(directTestBody)) // Granted port, but outside allow_names.
	netTestPublish(t, h.State, netTestRows())
	req = directRequest(directTestBody)
	req.SetBasicAuth("box.liner", netTestToken)
	checkHidden(req)
	consoleCheck(t, h, directRequest(directTestBody+strings.Repeat(" ", 4096-len(directTestBody))), 503)
	snap := h.State.snapshot.Load()
	netTestOnline(t, h.State, snap.byAddr[snap.byName["nas"]], 22)
	checkHidden(directRequest(directTestBody))
	for _, reason := range []string{"offline", "outside allow_names", "allow_proxy disabled", "direct not supported"} {
		if !strings.Contains(logs.String(), `"reason":"`+reason+`"`) {
			t.Errorf("missing log reason %q", reason)
		}
	}
}

func TestConsoleDirectOfflineSpecial(t *testing.T) {
	h := relayForwardConsole(t)
	s := h.State
	checkHidden := directHiddenCheck(t, h)
	forward := &NetForwardHandler{State: s}
	check := func(host string, connect int) {
		t.Helper()
		body := strings.Replace(directTestBody, "nas.liner:22", host, 1)
		checkHidden(directRequest(body))
		if w := relayForwardRequest(forward, host); w.Code != connect {
			t.Fatalf("CONNECT %s: got %d, want %d", host, w.Code, connect)
		}
	}
	check("example.org:443", 404) // Selected exit offline.
	testOnlineRelay(t, s, "nas", testRelaySession)
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	learned := s.learned.Load()
	s.mu.Lock()
	s.relays.Delete("nas")
	s.mu.Unlock()
	// Registration disappeared before binding. CONNECT still returns 502.
	body := strings.Replace(directTestBody, "nas.liner:22", relayForwardHost, 1)
	consoleCheck(t, h, directRequest(body), 503)
	if w := relayForwardRequest(forward, relayForwardHost); w.Code != 502 {
		t.Fatal(w.Code)
	}
	// Simulate a newer device snapshot with no grant for the learned route.
	netTestPublish(t, s, netTestRows())
	s.mu.Lock()
	s.learned.Store(learned)
	s.mu.Unlock()
	check(relayForwardHost, 502)
}

func TestNetDirectIPv6(t *testing.T) {
	for _, peer := range []string{"8.8.8.8:321", "[2606:4700::1]:321"} {
		p := netDirectPeer{Addrs: []string{
			"[2001:0:808:808::1]:80", "[2002:808:808::1]:80", "[2001:1::1]:80",
		}}
		p.candidates(netip.MustParseAddrPort(peer))
		if !slices.Equal(p.Addrs, []string{peer, "[2001:1::1]:80"}) {
			t.Errorf("Teredo/6to4 filtering: %v", p.Addrs)
		}
		p.Addrs = []string{peer, "[2606:4700::2]:53", "[2606:4700:0::2]:53", "[2001:4860::1]:80",
			"[2001:4860::2]:80", "10.0.0.1:123", "[fd00::1]:456", "[fc00::2]:789"}
		p.candidates(netip.MustParseAddrPort(peer))
		want := []string{peer, "[2606:4700::2]:53", "[2001:4860::1]:80", "10.0.0.1:123", "[fd00::1]:456", "[fc00::2]:789"}
		if !slices.Equal(p.Addrs, want) {
			t.Errorf("IPv6 limit: got %v want %v", p.Addrs, want)
		}
	}
}

func TestNetDirectCandidates(t *testing.T) {
	const observed = "8.8.8.8:321"
	for _, peer := range []string{observed, "192.168.0.7:87"} {
		p := netDirectPeer{Addrs: []string{
			observed, "8.8.8.8:323", "1.1.1.1:80", "192.168.0.7:87", "192.168.0.7:087", "10.0.0.1:1", "172.16.0.1:65535", "172.31.255.255:15", "172.32.0.1:80", "100.64.0.1:80",
			"[fc00::1]:2", "[fd00::2]:3", "[2606:4700:4700::1111]:53", "[2606:4700:4700:0::1111]:53",
			"[::1]:80", "127.0.0.1:22", "0.0.0.0:1234", "[::]:1234", "224.0.0.1:53", "[ff02::1]:5353", "169.254.0.1:80", "[fe80::1]:80", "[fd00::1%en0]:80", "[::ffff:1.2.3.4]:80", "[::ffff:10.0.0.1]:80", "[64:ff9b::808:808]:80",
			"10.1.2.3:0", "[fd00::1]:65536", "bad", "example.com:80", "10.0.0.1",
		}}
		p.candidates(netip.MustParseAddrPort(peer))
		want := []string{observed, "192.168.0.7:87", "10.0.0.1:1", "172.16.0.1:65535", "172.31.255.255:15", "[fc00::1]:2", "[fd00::2]:3", "[2606:4700:4700::1111]:53"}
		if peer != observed {
			want = want[1:]
		}
		if !slices.Equal(p.Addrs, want) {
			t.Fatalf("got %v want %v", p.Addrs, want)
		}
	}
}

func TestConsoleDirectLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := newNetConfig(t)
		c := cfg.Https[0].Web[0].Console
		writeNetFile(t, c.DeviceTable, netTestRows())
		h := testConsole(t, cfg)
		for round := range 3 {
			if round != 0 {
				time.Sleep(30 * time.Second)
			}
			for n := range 80 {
				body := strings.Replace(directTestBody, "nas.liner:22", fmt.Sprintf("device%d.liner:22", n), 1)
				consoleCheck(t, h, directRequest(body), 404)
			}
		}
		for range 80 {
			consoleCheck(t, h, directRequest(directTestBody), 503)
		}
		consoleCheck(t, h, directRequest(directTestBody), 429)
		req := directRequest(directTestBody)
		req.SetBasicAuth("nas.liner", netTestToken)
		consoleCheck(t, h, req, 503)
		time.Sleep(30 * time.Second)
		consoleCheck(t, h, directRequest(directTestBody), 503)
	})
}

func directHTTP3(t *testing.T, enabled *bool) (*HTTPWebConsoleHandler, context.Context, func() (*quic.Conn, *http3.ClientConn)) {
	t.Helper()
	cfg := newNetConfig(t)
	cfg.Https[0].Forward.Log = false
	c := cfg.Https[0].Web[0].Console
	c.Direct = enabled
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24"}
	writeNetFile(t, c.DeviceTable, netTestRows())
	h := testConsole(t, cfg)
	handler := netTestServer(h.State)
	handler.WebHandler = h
	handler.TunnelHandler.(*NetTunnelHandler).Config = cfg.Https[0]
	handler.ForwardHandler.(*NetForwardHandler).Config = cfg.Https[0]
	addr := netTestHTTP3Server(t, handler)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	return h, ctx, func() (*quic.Conn, *http3.ClientConn) {
		client, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { client.Close() })
		q, err := quic.Dial(ctx, client, addr, &tls.Config{NextProtos: []string{"h3"}, InsecureSkipVerify: true}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { q.CloseWithError(0, "") })
		return q, (&http3.Transport{}).NewClientConn(q)
	}
}

func directRegister(t *testing.T, ctx context.Context, cc *http3.ClientConn, header, path string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, "CONNECT", "https://net.example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.SetBasicAuth("nas.liner", netTestToken)
	req.Header.Set("User-Agent", TunnelUserAgent)
	req.Header.Set("Location", HTTPTunnelReverseTCPPathPrefix+path+"/")
	if header != "" {
		req.Header.Set("X-Liner-Direct", header)
	}
	if path == "relay.liner/3129" {
		req.Header.Set("X-Liner-Relay-Session", testRelaySession)
	}
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != 200 || resp.Header.Get("X-Liner-Direct") != "" {
		t.Fatalf("registration: %d %v", resp.StatusCode, resp.Header)
	}
}

func directPost(ctx context.Context, cc *http3.ClientConn, body string) <-chan *http.Response {
	result := make(chan *http.Response, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://net.example.com/console/api/direct", strings.NewReader(body))
		req.SetBasicAuth("desk.liner", netTestToken)
		req.Header.Set("X-Forwarded-For", "8.8.8.8")
		resp, _ := cc.RoundTrip(req)
		result <- resp
	}()
	return result
}

func directCheck(t *testing.T, ch <-chan *http.Response, want int) string {
	t.Helper()
	resp := <-ch
	if resp == nil {
		t.Fatal("no direct response")
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want || resp.Header.Get("X-Liner-Direct") != "" {
		t.Fatalf("expected %d got %d: %q %v", want, resp.StatusCode, b, err)
	}
	return string(b)
}

func directAccept(t *testing.T, ctx context.Context, q *quic.Conn, frame string) (*quic.Stream, string) {
	t.Helper()
	st, err := q.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	st.SetDeadline(deadline)
	b, err := io.ReadAll(st)
	if err != nil || !bytes.HasPrefix(b, []byte(frame)) {
		t.Fatalf("expected frame %q got %q %v", frame, b, err)
	}
	return st, string(b[4:])
}

const directNodeFP = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
const directReply = `{"fingerprint":"` + directNodeFP + `","addrs":["1.2.3.4:5","[fd00::1]:7","[fd00::1]:7"]}`

func TestNetDirectHTTP3(t *testing.T) {
	for _, tc := range []struct {
		name         string
		enabled      *bool
		header, want string
	}{
		{"disabled", new(false), "1", ""},
		{"no header", nil, "", ""},
		{"invalid header", nil, "0", ""},
		{"default", nil, "1", "1"},
		{"enabled", new(true), "1", "1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, ctx, dial := directHTTP3(t, tc.enabled)
			node, nc := dial()
			access, cc := dial()
			directRegister(t, ctx, nc, tc.header, ".liner/22")
			r := netTestWaitOnline(t, h.State)
			req, _ := http.NewRequestWithContext(ctx, "CONNECT", "https://nas.liner:22", nil)
			req.Header.Set("Proxy-Authorization", directRequest(directTestBody).Header.Get("Authorization"))
			resp, err := cc.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != 200 || resp.Header.Get("X-Liner-Direct") != tc.want {
				t.Fatalf("CONNECT: %d %v", resp.StatusCode, resp.Header)
			}
			st, msg := directAccept(t, ctx, node, "LQ\x01\x00")
			if msg != "" {
				t.Fatal(msg)
			}
			st.Close()
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if tc.want == "" {
				directCheck(t, directPost(ctx, cc, directTestBody), 404)
				check, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
				defer cancel()
				if _, err := node.AcceptStream(check); !errors.Is(err, context.DeadlineExceeded) {
					t.Fatal("unexpected stream", err)
				}
				return
			}
			for _, target := range []string{"NAS.LINER.:022", "10.201.0.10:22", "240.1.0.10:22"} {
				body := strings.Replace(directTestBody, "nas.liner:22", target, 1)
				body = strings.Replace(body, `"192.168.1.5:50000"`, `"1.2.3.4:5","192.168.1.5:50000","[::1]:80"`, 1)
				result := directPost(ctx, cc, body)
				st, msg := directAccept(t, ctx, node, "LQ\x01\x01")
				var grant struct {
					Name        string   `json:"name"`
					Fingerprint string   `json:"fingerprint"`
					Addrs       []string `json:"addrs"`
					ExpiresIn   int      `json:"expires_in"`
				}
				if decodeConsole(strings.NewReader(msg), &grant) != nil || grant.Name != "desk" || grant.Fingerprint != directTestFP || grant.ExpiresIn != 90 || !slices.Equal(grant.Addrs, []string{access.LocalAddr().String(), "192.168.1.5:50000"}) {
					t.Fatal(msg)
				}
				if _, err := io.WriteString(st, directReply); err != nil {
					t.Fatal(err)
				}
				st.Close()
				reply := directCheck(t, result, 200)
				var got struct {
					Fingerprint string   `json:"fingerprint"`
					Addrs       []string `json:"addrs"`
					ExpiresIn   int      `json:"expires_in"`
				}
				if decodeConsole(strings.NewReader(reply), &got) != nil || got.Fingerprint != directNodeFP || got.ExpiresIn != 90 || !slices.Equal(got.Addrs, []string{node.LocalAddr().String(), "[fd00::1]:7"}) {
					t.Fatal(reply)
				}
			}
			if r.streams.Load() != 0 {
				t.Fatal("leaked control stream")
			}
		})
	}
}

func TestNetDirectFailures(t *testing.T) {
	h, ctx, dial := directHTTP3(t, nil)
	node, nc := dial()
	_, cc := dial()
	directRegister(t, ctx, nc, "1", ".liner/22")
	r := netTestWaitOnline(t, h.State)
	for _, bad := range []string{"", "{", directReply + "{}", strings.Replace(directReply, directNodeFP, strings.ToUpper(directNodeFP), 1),
		strings.Replace(directReply, `"addrs"`, `"bad"`, 1), directReply + strings.Repeat(" ", 4097-len(directReply)), "reset", "cancel", "timeout", "disconnect"} {
		setup, cancel := context.WithCancel(ctx)
		start := time.Now()
		result := directPost(setup, cc, directTestBody)
		st, _ := directAccept(t, ctx, node, "LQ\x01\x01")
		switch bad {
		case "reset":
			io.WriteString(st, "{")
			st.CancelWrite(1)
		case "disconnect":
			node.CloseWithError(0, "")
		case "cancel":
			cancel()
			if resp := <-result; resp != nil {
				resp.Body.Close()
				t.Fatal("unexpected response")
			}
			until := time.Now().Add(time.Second)
			for r.streams.Load() != 0 && time.Now().Before(until) {
				runtime.Gosched()
			}
			if r.streams.Load() != 0 {
				t.Fatal("canceled request did not release stream")
			}
			st.CancelWrite(1)
			continue
		case "timeout":
			// Even a complete JSON object must be followed by FIN.
			io.WriteString(st, directReply)
		default:
			io.WriteString(st, bad)
			st.Close()
		}
		directCheck(t, result, 502)
		cancel()
		if bad == "timeout" {
			st.CancelWrite(1)
			if d := time.Since(start); d < 4900*time.Millisecond || d > 15*time.Second {
				t.Fatal("wrong timeout", d)
			}
		}
		if n := r.streams.Load(); n != 0 && !(bad == "disconnect" && n == math.MinInt64) {
			t.Fatalf("stream count %d", n)
		}
	}
}

func TestNetDirectAuthorization(t *testing.T) {
	for _, change := range []string{"deny", "revoke", "withdraw", "replace", "unrelated"} {
		t.Run(change, func(t *testing.T) {
			h, ctx, dial := directHTTP3(t, nil)
			node, nc := dial()
			_, cc := dial()
			directRegister(t, ctx, nc, "1", ".liner/22")
			s := h.State
			r := netTestWaitOnline(t, s)
			snap := s.snapshot.Load()
			d := snap.byAddr[snap.byName["desk"]]
			result := directPost(ctx, cc, directTestBody)
			st, _ := directAccept(t, ctx, node, "LQ\x01\x01")
			if r.streams.Load() != 1 {
				t.Fatal("control stream not counted")
			}
			want := 404
			switch change {
			case "unrelated":
				netTestPublish(t, s, strings.Split(netTestRows(), "box,")[0])
			case "deny":
				netTestPublish(t, s, strings.Replace(netTestRows(), ",,*\n", ",,box\n", 1))
			case "revoke":
				netTestPublish(t, s, strings.Split(netTestRows(), "desk,")[0])
				want = 401
			case "withdraw":
				netTestPublish(t, s, strings.Replace(netTestRows(), "|22,@own", ",@own", 1))
			case "replace":
				_, newNode := dial()
				directRegister(t, ctx, newNode, "", ".liner/22")
				select {
				case <-r.detached:
				case <-ctx.Done():
					t.Fatal("not replaced")
				}
			}
			if change == "withdraw" || change == "replace" {
				if _, status, _ := s.grantDirect(ctx, snap, r, d, netDirectGrant{}); status != 503 {
					t.Fatal("opened after detachment")
				}
				select {
				case <-r.idle:
					t.Fatal("premature drain")
				default:
				}
			}
			io.WriteString(st, directReply)
			st.Close()
			if change == "unrelated" {
				directCheck(t, result, 200)
				return
			}
			if body := directCheck(t, result, 503); strings.Contains(body, "authorization changed") || strings.Contains(body, "detached") {
				t.Fatal("disclosed grant change", body)
			}
			if n := r.streams.Load(); n != 0 && n != math.MinInt64 {
				t.Fatalf("stream count %d", n)
			}
			if change == "withdraw" || change == "replace" {
				select {
				case <-r.idle:
				case <-ctx.Done():
					t.Fatal("drain failed")
				}
			}
			for _, target := range []string{"nas.liner:22", "10.201.0.10:22", "240.1.0.10:22"} {
				directCheck(t, directPost(ctx, cc, strings.Replace(directTestBody, "nas.liner:22", target, 1)), want)
			}
		})
	}
}

func TestNetDirectSpecialPorts(t *testing.T) {
	h, ctx, dial := directHTTP3(t, nil)
	s := h.State
	netTestPublish(t, s, netRelayRows()+"desk,"+consoleDigest(netTestToken)+",home,240.1.0.12,0,1,,*,,0,nas,,,\n")
	_, exit := dial()
	child, relay := dial()
	_, cc := dial()
	directRegister(t, ctx, exit, "1", "exit.liner/3128")
	directRegister(t, ctx, relay, "1", "relay.liner/3129")
	if netTestWaitRelay(t, s, nil).direct {
		t.Fatal("relay opted in")
	}
	for {
		r, ok := s.exits.Load("nas")
		if ok {
			if r.direct {
				t.Fatal("exit opted in")
			}
			break
		}
		if ctx.Err() != nil {
			t.Fatal("exit offline")
		}
		runtime.Gosched()
	}
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	directCheck(t, directPost(ctx, cc, strings.Replace(directTestBody, "nas.liner:22", "example.com:443", 1)), 404)
	// A legacy relay rejects POST but keeps the session for further opens.
	for range 2 {
		result := directPost(ctx, cc, strings.Replace(directTestBody, "nas.liner:22", relayForwardHost, 1))
		st, err := child.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		directTestRead(t, st, HTTP3TunnelOpenFrame)
		req, err := http.ReadRequest(bufio.NewReader(st))
		if err != nil || req.Method != "POST" || req.RequestURI != "/console/api/direct" || req.Header.Get("X-Liner-Hops") != "8" || req.Header.Get("Authorization") != "" {
			t.Fatal("wrong relay request", err)
		}
		io.WriteString(st, "HTTP/1.1 400 Bad Request\r\n\r\n")
		st.CancelRead(0)
		st.Close()
		directCheck(t, result, 404)
	}
}

func TestNetDirectProtocols(t *testing.T) {
	cfg := newNetConfig(t)
	s := netTestState(t)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	h := &NetTunnelHandler{Config: cfg.Https[0], State: s}
	for _, proto := range []int{2, 3} {
		req, ri := netTestRequest("nas")
		req.ProtoMajor = proto
		req.Header.Set("X-Liner-Direct", "1")
		if proto == 2 {
			req.Header.Set("User-Agent", TunnelUserAgent)
		}
		body, pw := io.Pipe()
		req.Body = body
		r, status := s.reserve(d, 22, ri.RemoteAddr.Addr(), nil)
		if status != 0 {
			t.Fatal(status)
		}
		if _, err := h.handshake(httptest.NewRecorder(), req, ri, r, "nas.liner:22"); err != nil || r.direct {
			t.Fatalf("yamux HTTP/%d: %v direct=%v", proto, err, r.direct)
		}
		pw.Close()
		r.close()
		s.finishHandshake(r, false)
	}
	r := netTestOnline(t, s, d, 22)
	r.direct = true
	f := &NetForwardHandler{State: s}
	req, _ := netTestRequest("desk")
	req.ProtoMajor, req.Proto = 3, "HTTP/3.0"
	w := httptest.NewRecorder()
	f.ServeHTTP(w, req)
	if w.Code != 502 || w.Header().Get("X-Liner-Direct") != "" {
		t.Fatal("hint on failed open")
	}
	r.open = func(context.Context) (net.Conn, error) { c, p := net.Pipe(); p.Close(); return c, nil }
	w = relayForwardRequest(f, "nas.liner:22")
	if w.Code != 200 || w.Header().Get("X-Liner-Direct") != "" {
		t.Fatal("unexpected H2 response", w.Code)
	}
}
