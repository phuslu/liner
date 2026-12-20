package main

import (
	"encoding/json"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestTunMeshGrant(t *testing.T) {
	const lan = "10.201.0.0/16"
	approved := func() consoleJoinResult {
		return consoleJoinResult{
			Status: "approved", TunRoutes: []string{}, AvailableRoutes: []string{},
			ConsoleGrant: &ConsoleGrant{
				Name: "nas", Group: "home", Address: "240.1.2.10", Allow: "@own",
				Roles: []string{"service", "access"}, Ports: []uint16{22, 80, 443},
			},
			Groups: []consoleSubnet{
				{Name: "default", Subnet: "240.0.0.0/16"},
				{Name: "home", Subnet: "240.1.0.0/16", LAN: lan},
			},
		}
	}
	h := TunHandler{
		meshEntry:  must(url.Parse("https://nas.liner:test@entry.example.org/console/api/self?tun=1")),
		meshRoutes: []netip.Prefix{netip.MustParsePrefix(lan)},
		meshTunnels: []TunnelConfig{
			{Dialer: "net", RemoteListen: []string{".liner:22"}, ProxyPass: "127.0.0.1:2222"},
			{Dialer: "net", RemoteListen: []string{"nas.liner:80"}, ProxyPass: "[::1]:8080"},
			{Dialer: "net", RemoteListen: []string{".liner:90"}, ProxyPass: "127.0.0.1:90"},
			{Dialer: "other", RemoteListen: []string{".liner:443"}, ProxyPass: "127.0.0.1:443"},
			{Dialer: "net", RemoteListen: []string{"other.liner:443"}, ProxyPass: "127.0.0.1:443"},
			{Dialer: "net", RemoteListen: []string{"exit.liner:443"}, ProxyPass: "240.0.0.1:443"},
		},
	}
	check := func(j consoleJoinResult, address netip.Addr, ports map[uint16]netip.AddrPort) {
		t.Helper()
		got, err := h.meshGrant(j)
		if err != nil || got == nil || got.address != address || !maps.Equal(got.ports, ports) {
			t.Errorf("meshGrant = %+v, %v, want address %v ports %v", got, err, address, ports)
		}
	}
	addr := netip.MustParseAddr("10.201.2.10")
	want := map[uint16]netip.AddrPort{
		22: netip.MustParseAddrPort("127.0.0.1:2222"),
		80: netip.MustParseAddrPort("[::1]:8080"),
	}
	j := approved()
	check(j, addr, want)
	j.Allow = "other|nas"
	check(j, addr, want)
	j = approved()
	j.Groups[1].LAN = ""
	check(j, netip.Addr{}, nil)
	j = approved()
	j.Allow = "other|@default"
	check(j, addr, nil)
	j = approved()
	j.Roles, j.Ports = []string{"access"}, nil
	check(j, addr, nil)

	for name, change := range map[string]func(*consoleJoinResult){
		"pending":            func(j *consoleJoinResult) { j.Status = "pending" },
		"missing grant":      func(j *consoleJoinResult) { j.ConsoleGrant = nil },
		"invalid port":       func(j *consoleJoinResult) { j.Ports[0] = 0 },
		"wrong device":       func(j *consoleJoinResult) { j.Name = "other" },
		"no access":          func(j *consoleJoinResult) { j.Roles = []string{"service"} },
		"missing tun routes": func(j *consoleJoinResult) { j.TunRoutes = nil },
		"missing group":      func(j *consoleJoinResult) { j.Group = "missing" },
		"duplicate group":    func(j *consoleJoinResult) { j.Groups = append(j.Groups, j.Groups[1]) },
		"outside subnet":     func(j *consoleJoinResult) { j.Address = "240.0.2.10" },
		"LAN size mismatch":  func(j *consoleJoinResult) { j.Groups[1].Subnet = "240.1.2.0/24" },
		"unconfigured LAN":   func(j *consoleJoinResult) { j.Groups[1].LAN = "10.202.0.0/16" },
	} {
		j := approved()
		change(&j)
		if _, err := h.meshGrant(j); err == nil {
			t.Errorf("accepted %s", name)
		}
	}

	onlyHTTP := map[uint16]netip.AddrPort{80: want[80]}
	for _, target := range []string{"localhost:22", "192.168.1.1:22", "127.0.0.1:0", "127.0.0.1"} {
		h.meshTunnels[0].ProxyPass = target
		check(approved(), addr, onlyHTTP)
	}
	h.meshTunnels[0].ProxyPass = "127.0.0.1:2222"
	duplicate := TunnelConfig{Dialer: "net", RemoteListen: []string{"nas.liner:22"}, ProxyPass: "127.0.0.1:22"}
	h.meshTunnels = append(h.meshTunnels, duplicate)
	check(approved(), addr, onlyHTTP)
	h.meshTunnels = append(h.meshTunnels, duplicate)
	check(approved(), addr, onlyHTTP)
	h.meshTunnels = nil
	check(approved(), addr, nil)
}

func TestTunMeshSelfDial(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, e := ln.Accept()
		if e == nil {
			defer c.Close()
			io.WriteString(c, "ok")
		}
	}()
	var calls, status atomic.Int32
	pin := new(tunMeshPin)
	publish := func() {
		ip := netip.MustParseAddr("127.0.0.1")
		pin.ip.Store(&ip)
	}
	var rebind atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.TLS.ServerName != "example.com" || !strings.HasPrefix(r.Host, "example.com:") {
			t.Error("lost control request authority")
		}
		if rebind.Swap(false) {
			publish()
		}
		name, token, ok := r.BasicAuth()
		if !ok || name != "nas.liner" || token != netTestToken || r.Method != "GET" || r.URL.RequestURI() != "/console/api/self?tun=1" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("unexpected control request")
			w.WriteHeader(403)
			return
		}
		if code := int(status.Load()); code != 0 {
			w.Header().Set("Location", "/other")
			w.WriteHeader(code)
			return
		}
		reply := consoleJoinResult{Status: "approved", TunRoutes: []string{},
			ConsoleGrant: &ConsoleGrant{Name: "nas", Group: "home", Address: "240.1.0.10", Roles: []string{"service", "access"}, Allow: "*", Ports: []uint16{22}},
			Groups:       []consoleSubnet{{Name: "home", Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24"}}}
		json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{reply})
	}))
	defer srv.Close()
	remote := new(HTTP3Dialer)
	local := &LocalDialer{Interface: "192.0.2.1", DnsResolver: &DnsResolver{}}
	h := TunHandler{meshPin: pin, LocalDialer: local, Dialers: map[string]Dialer{"net": remote}}
	h.Config.Mesh = true
	h.Config.Forward.Dialer = "net"
	h.Config.Routes = []string{"10.201.0.0/24"}
	if err := h.loadMeshRoutes(); err != nil {
		t.Fatal(err)
	}
	entry := "http3://nas.liner:" + netTestToken + "@" + strings.Replace(strings.TrimPrefix(srv.URL, "https://"), "127.0.0.1", "example.com", 1)
	for _, raw := range []string{entry + "?insecure=true", strings.Replace(entry, "http3", "https", 1) + "?resolve=127.0.0.1", entry + "/path", strings.Replace(entry, "http3", "http", 1), srv.URL} {
		if err := h.setupMeshSelf(raw, nil); err == nil || strings.Contains(err.Error(), netTestToken) {
			t.Fatal("invalid entry accepted or credential reflected")
		}
	}
	if err := h.setupMeshSelf(entry, []TunnelConfig{{Dialer: "net", RemoteListen: []string{".liner:22"}, ProxyPass: ln.Addr().String()}}); err != nil {
		t.Fatal(err)
	}
	tr := h.meshClient.Transport.(*http.Transport)
	if tr.DialContext == nil || tr.TLSClientConfig != nil && tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected bound control dialer and verified TLS")
	}
	tr.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	h.local.Store(&LocalDialer{Interface: "127.0.0.1", DnsResolver: local.DnsResolver})

	target := netip.MustParseAddrPort("10.201.0.10:22")
	req := TunRequest{Network: "udp", ServerAddr: target, Port: 22}
	if _, _, _, ok := h.prepareDial(&req); ok || calls.Load() != 0 {
		t.Fatal("mesh UDP entered self lookup")
	}
	if h.currentMeshSelf(t.Context()) != nil || calls.Load() != 0 {
		t.Fatal("requested grant before entry was ready")
	}
	publish()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			q := TunRequest{Network: "tcp", ServerAddr: target, Port: 22}
			_, d, name, ok := h.prepareDial(&q)
			l, isLocal := d.(*LocalDialer)
			if !ok || !isLocal || l == local || l.Interface != "" || l.DnsResolver != local.DnsResolver || name != "loopback" || q.ServerAddr != target || q.meshProxy.String() != ln.Addr().String() {
				t.Error("bad self dial plan")
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 || local.Interface != "192.0.2.1" {
		t.Fatal("concurrent refresh or physical dialer changed")
	}
	pin.ip.Store(nil)
	if h.currentMeshSelf(t.Context()) != nil {
		t.Fatal("reused grant during rebind")
	}
	publish()
	rebind.Store(true)
	if h.currentMeshSelf(t.Context()) != nil || calls.Load() != 2 {
		t.Fatal("accepted stale grant after rebind")
	}
	if h.currentMeshSelf(t.Context()) == nil || calls.Load() != 3 {
		t.Fatal("failed to refresh grant on new network")
	}
	req.Network = "tcp"
	ctx, d, _, ok := h.prepareDial(&req)
	if !ok {
		t.Fatal("self service rejected")
	}
	conn, err := d.DialContext(ctx, "tcp", req.meshProxy.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var b [2]byte
	if _, err = io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "ok" {
		t.Fatal("loopback data not received", err)
	}
	req.ServerAddr = netip.MustParseAddrPort("10.201.0.10:23")
	req.Port = 23
	if _, _, _, ok := h.prepareDial(&req); ok || req.meshProxy.IsValid() {
		t.Fatal("unpublished port allowed")
	}
	req.ServerAddr = netip.MustParseAddrPort("10.201.0.11:23")
	if _, d, _, ok := h.prepareDial(&req); !ok || d != remote || req.meshProxy.IsValid() {
		t.Fatal("peer redirected to self")
	}

	req.ServerAddr, req.Port = target, 22
	h.meshSelf.Load().expires = time.Now().Add(-time.Second)
	for _, code := range []int32{302, 401} {
		status.Store(code)
		publish()
		before := calls.Load()
		for range 2 {
			if _, _, _, ok := h.prepareDial(&req); ok || req.meshProxy.IsValid() {
				t.Fatal("stale authorization used")
			}
		}
		if calls.Load() != before+1 {
			t.Fatal("redirect followed or failed lookup retried immediately")
		}
	}
	status.Store(0)
	publish()
	if h.currentMeshSelf(t.Context()) == nil {
		t.Fatal("old network retry delay blocked a new grant")
	}
}
