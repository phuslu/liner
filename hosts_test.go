package main

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phuslu/lru"
)

func TestHostsConfig(t *testing.T) {
	t.Chdir(t.TempDir())
	writeNetFile(t, "entry.yaml", `global: {hosts: {nas: 240.8.0.1, pc: 240.8.0.2}, log_level: info}`)
	if err := os.Mkdir("entry.d", 0700); err != nil {
		t.Fatal(err)
	}
	writeNetFile(t, "entry.d/more.yaml", `global: {hosts: {nas: 240.8.0.3, tv: 240.8.0.1}, log_level: debug}`)
	cfg, err := NewConfig("entry.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Global.LogLevel != "info" || !maps.Equal(cfg.Global.Hosts, map[string]string{"nas": "240.8.0.3", "pc": "240.8.0.2", "tv": "240.8.0.1"}) {
		t.Fatal("unexpected overlay", cfg.Global)
	}
	if err := CheckNet(cfg); err != nil {
		t.Fatal(err)
	}
	for _, hosts := range []map[string]string{
		{"nas.liner": "240.8.0.1"},
		{"240": "240.8.0.1"},
		{"-nas": "240.8.0.1"},
		{"NAS": "240.8.0.1"},
		{"exit": "240.8.0.1"},
		{"nas": "241.8.0.1"}, {"nas": "240.invalid"}, {"nas": "::ffff:240.8.0.1"}, {"nas": "240.8.0.1", "tv": "240.8.0.1"},
	} {
		cfg.Global.Hosts = hosts
		if err := CheckNet(cfg); err == nil {
			t.Errorf("accepted %v", hosts)
		}
	}
	cfg = newNetConfig(t)
	for _, hosts := range []map[string]string{{"nas": "240.8.0.1"},
		{"pc": "240.1.0.42"}, {"pc": "240.128.0.0"}} {
		cfg.Global.Hosts = hosts
		if err := CheckNet(cfg); err == nil {
			t.Errorf("accepted mesh conflict %v", hosts)
		}
	}
	cfg.Global.Hosts = map[string]string{"box": "240.8.0.1"}
	if err := CheckNet(cfg); err != nil {
		t.Fatal(err)
	}
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netTestRows())
	if err := CheckNet(cfg); err == nil {
		t.Fatal("accepted name of offline device")
	}
	if _, _, err := LoadNet(cfg, netTestDialers()); err == nil {
		t.Fatal("device added after check")
	}
	cfg.Global.Hosts = map[string]string{"pc": "240.8.0.1"}
	h := testConsole(t, cfg)
	consoleAPI(t, h, "keys", consolePCKey, 409)
	id := consoleSubmit(t, h)
	consoleAPI(t, h, "approve", consoleApproval(id, "pc"), 409)
	consoleAPI(t, h, "approve", consoleApproval(id, "new-pc"), 200)
}

func TestHostsSameAddress(t *testing.T) {
	s, raw, view := netTestExposed(t, newNetConfig(t))
	snap := s.snapshot.Load()
	nas := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, nas, 22)
	// Deliberately impossible in a validated config. The two sources must
	// remain distinct even if their address keys happen to coincide.
	view.hosts = map[string]string{"manual": nas.address.String()}
	key := r.md.Address
	ctx := MemoryDialersWith(t.Context(), view)
	check := func(addr string, want *MemoryDialer) {
		t.Helper()
		got, err := view.lookup(addr)
		if got != want || (err != nil) != (want == nil) {
			t.Fatalf("lookup %s = %p %v, want %p", addr, got, err, want)
		}
	}
	check("manual.liner:22", nil)
	for range 2 {
		legacy := &MemoryDialer{Address: key}
		raw.Store(key, legacy)
		check("NaS.LINER.:022", r.md)
		check("manual.liner:22", legacy)
		check(key, legacy)
		if MemoryDialerOf(ctx, "tcp", "manual.liner:22") != nil || MemoryDialerOf(ctx, "tcp", "nas.liner:22") != nil {
			t.Fatal("exact lookup resolved names")
		}
		if _, err := legacy.DialContext(ctx, "tcp", "manual.liner:22"); err == nil || errors.Is(err, net.ErrClosed) {
			t.Fatal("dialer no longer checks address")
		}
		if _, err := (&LocalDialer{PublicOnly: true}).DialContext(ctx, "tcp", "manual.liner:22"); err == nil || errors.Is(err, net.ErrClosed) {
			t.Fatal("public_only bypassed")
		}
	}
	raw.Delete(key)
	check("manual.liner:22", nil)
	check(key, r.md)
	legacy := &MemoryDialer{Address: key}
	raw.Store(key, legacy)
	netTestPublish(t, s, netDeviceHeader+"\n")
	if got, err := view.lookup("nas.liner:22"); got != nil || err != nil {
		t.Fatal("removed device still owns its name", got, err)
	}
	check("manual.liner:22", legacy)
	check(key, legacy)
}

func hostsTable(t *testing.T, cfg *Config) *MemoryDialers {
	t.Helper()
	_, view, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	return view
}

func hostsTunnel(t *testing.T, table *MemoryDialers) *HTTPTunnelHandler {
	t.Helper()
	h := &HTTPTunnelHandler{MemoryDialers: table}
	h.Config.Tunnel.AuthTable = filepath.Join(t.TempDir(), "auth.csv")
	writeNetFile(t, h.Config.Tunnel.AuthTable, "username,password,allow_tunnel\nnode,test,1\n")
	h.Config.Tunnel.AllowListens = []string{"240.8.0.1"}
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestHostsRegistrationPolicy(t *testing.T) {
	cfg := newNetConfig(t)
	cfg.Global.Hosts = map[string]string{"manual": "240.8.0.1", "other": "240.8.0.2"}
	s, raw, _ := netTestExposed(t, cfg)
	h := hostsTunnel(t, raw)
	raw.Store("240.8.0.1:22", &MemoryDialer{Address: "240.8.0.1:22"})
	for _, online := range []bool{false, true} {
		if online {
			snap := s.snapshot.Load()
			netTestOnline(t, s, snap.byAddr[snap.byName["nas"]], 22)
		}
		for host, want := range map[string]int{"nas": 400, "nas.liner": 400, "box": 400, "manual.liner": 400, "missing": 400, "other": 403, "240.1.0.10": 403, "manual": 500, "240.8.0.1": 500} {
			ri := &HTTPRequestInfo{AuthUserInfo: AuthUserInfo{Username: "node", Password: "test"}}
			req := httptest.NewRequestWithContext(context.WithValue(t.Context(), HTTPRequestInfoContextKey, ri), "GET", HTTPTunnelReverseTCPPathPrefix+host+"/22/", nil)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != want {
				t.Fatalf("online=%v %s status %d: %s", online, host, w.Code, w.Body.String())
			}
		}
	}
}

func TestHostsTunnel(t *testing.T) {
	// Enable extended CONNECT at process startup, as for TestTunnelNetEndToEnd.
	if os.Getenv("LINER_TEST_HOSTS") == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHostsTunnel$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "LINER_TEST_HOSTS=1", "GODEBUG="+os.Getenv("GODEBUG")+",http2xconnect=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	for _, scheme := range []string{"https", "http2", "http3"} {
		t.Run(scheme, func(t *testing.T) {
			cfg := &Config{}
			cfg.Global.Hosts = map[string]string{"nas": "240.8.0.1"}
			table := hostsTable(t, cfg)
			handler := netTestServer(nil)
			handler.TunnelHandler = hostsTunnel(t, table)
			var addr net.Addr
			if scheme == "http3" {
				addr = netTestHTTP3Server(t, handler)
			} else {
				server := httptest.NewUnstartedServer(handler)
				server.EnableHTTP2 = scheme == "http2"
				server.StartTLS()
				defer server.Close()
				addr = server.Listener.Addr()
			}
			_, port, _ := net.SplitHostPort(addr.String())
			endpoint := scheme + "://node:test@net.example.com:" + port + "?resolve=127.0.0.1&insecure=true"
			node := TunnelHandler{Config: TunnelConfig{RemoteListen: []string{"nas:22"}, Dialer: scheme}, Dialers: map[string]string{scheme: endpoint}, LocalDialer: &net.Dialer{}}
			if err := node.Load(); err != nil || node.netPort != 0 {
				t.Fatalf("legacy node entered mesh mode: %v", err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			open := node.h1tunnel
			switch scheme {
			case "http2":
				open = node.h2tunnel
			case "http3":
				open = node.h3tunnel
			}
			ln, err := open(ctx, scheme, endpoint)
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			for {
				if _, ok := table.Load("240.8.0.1:22"); ok {
					break
				}
				if ctx.Err() != nil {
					t.Fatal("not registered")
				}
				time.Sleep(time.Millisecond)
			}
			for _, target := range []string{"nas.liner:22", "240.8.0.1:22"} {
				go func() {
					peer, err := ln.Accept()
					if err == nil {
						defer peer.Close()
						io.WriteString(peer, "ok")
					}
				}()
				hostsRead(t, MemoryDialersWith(ctx, table), &LocalDialer{}, target, "ok")
			}
			if scheme == "http3" {
				ln.Close()
				for table.Size() != 0 && ctx.Err() == nil {
					time.Sleep(time.Millisecond)
				}
				if got, err := table.lookup("nas.liner:22"); got != nil || err == nil {
					t.Fatal("withdrawn registration remained reachable")
				}
			}
		})
	}
}

func TestHostsDNS(t *testing.T) {
	cfg := &Config{}
	cfg.Global.Hosts = map[string]string{"nas": "240.8.0.1"}
	for _, config := range []*Config{{}, cfg, newNetConfig(t)} {
		view := hostsTable(t, config)
		enabled := config.Global.Hosts != nil || len(config.Https) > 0
		pool := DnsResolverPool{localNames: view.localNames, Cache: lru.NewTTLCache[DnsResolverCacheKey, []netip.Addr](8)}
		r, err := pool.Get("udp://127.0.0.1:53", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		r.Client.Dialer = tunTestDialer(func(context.Context, string, string) (net.Conn, error) { calls.Add(1); return nil, net.ErrClosed })
		ctx := MemoryDialersWith(t.Context(), view)
		const host = "NaS.LINER."
		if _, err := r.LookupNetIP(ctx, "ip4", host); err == nil {
			t.Fatal("unexpected lookup success")
		}
		if !enabled {
			if calls.Load() == 0 {
				t.Fatal("ordinary process stopped resolving names")
			}
			continue
		}
		r.Cache.Set(DnsResolverCacheKey{r.Client.Addr, host}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
		if _, err := r.LookupNetIP(ctx, "ip", host); err == nil {
			t.Fatal("cache bypassed local-name guard")
		}
		f := &Functions{DnsResolver: r, ctx: ctx}
		if f.isInNet(host+":22", "127.0.0.0/8") || f.isInNet("missing.liner", "0.0.0.0/0") {
			t.Fatal("template bypassed guard")
		}
		d := LocalDialer{DnsResolver: r}
		for _, network := range []string{"tcp", "udp", "udp4", "udp6"} {
			for _, name := range []string{host, "missing.liner", "bad.name.LiNeR."} {
				if _, err := d.DialContext(ctx, network, name+":22"); err == nil || strings.HasPrefix(network, "udp") && !errors.Is(err, errors.ErrUnsupported) {
					t.Fatalf("%s %s: %v", network, name, err)
				}
			}
		}
		if _, err := d.DialContext(t.Context(), "tcp", "missing.liner:22"); err == nil {
			t.Fatal("unguarded local dial")
		}
		tcp := HTTPWebProxyHandler{Pass: "tcp://missing.liner:22", MemoryDialers: view, Transport: &http.Transport{DialContext: d.DialContext}}
		if err := tcp.Load(ctx); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		tcp.ServeHTTP(rec, httptest.NewRequestWithContext(context.WithValue(ctx, HTTPRequestInfoContextKey, &HTTPRequestInfo{}), "GET", "/", nil))
		if rec.Code != 502 || !strings.Contains(rec.Body.String(), "no DNS records") {
			t.Fatal(rec.Code, rec.Body.String())
		}
		proxy := HTTPDialer{Host: host, Resolve: "127.0.0.1", TLS: true, ECH: true, DnsResolver: r,
			Dialer: tunTestDialer(func(context.Context, string, string) (net.Conn, error) {
				client, peer := net.Pipe()
				peer.Close()
				return client, nil
			}),
		}
		if _, err := proxy.DialContext(ctx, "tcp", "target.liner:22"); err == nil || !strings.Contains(err.Error(), "no DNS records") {
			t.Fatalf("proxy ECH: %v", err)
		}
		web := HTTPWebProxyHandler{Pass: "http3://" + host, MemoryDialers: view}
		if err := web.Load(ctx); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		web.ServeHTTP(w, httptest.NewRequestWithContext(context.WithValue(ctx, HTTPRequestInfoContextKey, &HTTPRequestInfo{}), "GET", "/", nil))
		if w.Code != 502 || !strings.Contains(w.Body.String(), "local names") {
			t.Fatal(w.Code, w.Body.String())
		}
		node := TunnelHandler{DnsResolver: r}
		if _, err := node.h1tunnel(ctx, "edge", "https://user:test@nas.liner?ech=true"); err == nil {
			t.Fatal("tunnel ECH lookup succeeded")
		}
		if _, _, err := node.h3dail(ctx, &url.URL{Host: host}); err == nil || !strings.Contains(err.Error(), "local names") {
			t.Fatalf("QUIC tunnel: %v", err)
		}
		if _, err := (&HTTP3Dialer{Host: host, DnsResolver: r}).DialContext(ctx, "tcp", "example.org:22"); err == nil || !strings.Contains(err.Error(), "local names") {
			t.Fatalf("QUIC proxy: %v", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("%d unexpected DNS calls", calls.Load())
		}
	}
}

func TestHostsTunBypass(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		r := DnsResolver{localNames: enabled}
		var names []bypassName
		for _, host := range []string{"NaS.LINER.", "nas.liner", "proxy.example", "proxy.example"} {
			names = appendBypassName(names, &r, host, false)
		}
		want := []bypassName{{"NaS.LINER.", false}, {"nas.liner", false}, {"proxy.example", false}}
		if enabled {
			want = want[2:]
		}
		if !slices.Equal(names, want) {
			t.Fatalf("enabled=%v: %v", enabled, names)
		}
	}
}
