package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestConsoleRelaySave(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	writeNetFile(t, c.DeviceTable, netTestRows())
	h := testConsole(t, cfg)
	snap := h.State.snapshot.Load()
	if d := snap.byAddr[snap.byName["nas"]]; len(d.relay) != 0 || d.relayPort != 0 {
		t.Fatal("legacy device acquired a relay grant")
	}
	for _, v := range []string{"@home", "db|@own", "*|pc", "pc||db", "none", "exit", "relay", "Upper", "a.b"} {
		consoleAPI(t, h, "set", `{"name":"nas","relay":"`+v+`"}`, 400)
	}
	consoleAPI(t, h, "set", `{"name":"nas","relay":"db|pc"}`, 200)
	b := string(must(os.ReadFile(c.DeviceTable)))
	if !strings.HasPrefix(b, netDeviceHeader+"\n") || !strings.Contains(b, ",db|pc,3129\n") {
		t.Fatal("missing relay grant")
	}
	snap = h.State.snapshot.Load()
	consoleAPI(t, h, "set", `{"name":"box","relay":"pc|other"}`, 409)
	if h.State.snapshot.Load() != snap || string(must(os.ReadFile(c.DeviceTable))) != b {
		t.Fatal("conflict changed disk")
	}
	consoleAPI(t, h, "set", `{"name":"box","relay":"*"}`, 200)
	h.State.writeMu.Lock()
	info := h.State.deviceFile
	h.State.writeMu.Unlock()
	consoleAPI(t, h, "set", `{"name":"nas","relay":"*"}`, 409)
	if !sameConsoleTable(c.DeviceTable, info) {
		t.Fatal("duplicate wildcard replaced the device table")
	}
	var list consoleList[consoleDevice]
	if err := json.Unmarshal([]byte(consoleAPI(t, h, "devices", "", 200)), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 3 || list.Items[2].Name != "nas" || list.Items[2].Relay != "db|pc" || list.Items[2].RelayPort != 3129 || list.Items[0].Relay != "*" {
		t.Fatal("incorrect device view")
	}
	consoleAPI(t, h, "set", `{"name":"nas","relay":""}`, 200)
	reloaded, _, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	snap = reloaded.snapshot.Load()
	d := *snap.byAddr[snap.byName["nas"]]
	if len(d.relay) != 0 || d.relayPort != 3129 || !slices.Equal(snap.byAddr[snap.byName["box"]].relay, []string{"*"}) {
		t.Fatal("incorrect relay round trip")
	}
	consoleAPI(t, h, "set", `{"name":"nas","relay_port":8123}`, 400)
	rows := maps.Clone(snap.byAddr)
	rows[d.address] = &d
	h.State.writeMu.Lock()
	defer h.State.writeMu.Unlock()
	for _, p := range []uint16{0, 8123} {
		d.relayPort = p
		if h.save(rows, os.Rename) == nil {
			t.Fatal("changed established relay port")
		}
	}
}

func netRelayRows() string {
	return netDeviceHeader + "\n" +
		"nas," + consoleDigest(netTestToken) + ",home,240.1.0.10,1,1,22,*,,1,,3128,db|cache,3129\n" +
		"box," + consoleDigest(netTestToken) + ",home,240.1.0.11,1,0,,,,0,,,*,8123\n"
}

func TestNetRelayColumns(t *testing.T) {
	s := netTestState(t)
	rows := netRelayRows()
	for _, tc := range []struct{ from, to string }{
		{"db|cache", "*"}, {"*,8123", "other|cache,8123"}, {"db|cache", "@home"}, {"db|cache", "db|*"}, {"db|cache", "a|"}, {"db|cache", "relay"},
		{"db|cache,3129", "db,22"}, {"db|cache,3129", ",22"}, {"db|cache,3129", "db,3128"}, {"db|cache,3129", ",3128"}, {"3128,db|cache,3129", "3129,db,3129"}, {"22,*,", "3129,*,"}, {"1,0,,,,0", "0,1,,,,0"},
		{"8123", "0"}, {"8123", "01"}, {"8123", "65536"}, {"8123", "-1"}, {"8123", "1|2"},
	} {
		if _, err := parseNetDevices(strings.NewReader(strings.Replace(rows, tc.from, tc.to, 1)), s.groups); err == nil {
			t.Errorf("accepted %q -> %q", tc.from, tc.to)
		}
	}
	var ports []string
	for i := 1; i <= 32; i++ {
		ports = append(ports, strconv.Itoa(i))
	}
	for _, tc := range []struct {
		exit  string
		n     int
		valid bool
	}{{"1", 30, true}, {"1", 31, false}, {"0", 31, true}, {"0", 32, false}} {
		data := strings.Replace(rows, ",22,*,,1,", ","+strings.Join(ports[:tc.n], "|")+",*,,"+tc.exit+",", 1)
		if _, err := parseNetDevices(strings.NewReader(data), s.groups); (err == nil) != tc.valid {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	for _, tc := range []struct {
		column, value, relay string
		port                 uint16
	}{{"relay", "db|cache", "db|cache", 3129}, {"relay_port", "65535", "", 65535}} {
		data := tc.column + "," + testDeviceHeader + tc.value + ",nas," + testNetDigest + ",home,240.1.0.10,1,0,22,\n"
		snap := netTestPublish(t, s, data)
		if d := snap.byAddr[snap.byName["nas"]]; d.relayPort != tc.port || strings.Join(d.relay, "|") != tc.relay {
			t.Errorf("wrong defaults for %s", tc.column)
		}
	}
	prev := netTestPublish(t, s, rows)
	snap := netTestPublish(t, s, strings.Replace(rows, "8123", "8124", 1))
	if prev.byAddr[snap.byName["box"]] == snap.byAddr[snap.byName["box"]] || prev.byAddr[snap.byName["nas"]] != snap.byAddr[snap.byName["nas"]] {
		t.Fatal("relay port did not change just its device generation")
	}
}

func TestConsoleRelayPermissions(t *testing.T) {
	h := testConsole(t, nil)
	consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
	const set = `{"name":"pc","relay":"db"}`
	r := consoleRequest("set", set, "")
	r.SetBasicAuth("pc.liner", netTestToken)
	consoleCheck(t, h, r, 401)
	consoleCheck(t, h, consoleRequest("set", set, consoleDisabled), 403)
	key := issueConsoleKey(t, h, `{"name":"box","roles":["access"]}`, 200)
	for _, field := range []string{`"relay":"*"`, `"relay_port":3129`} {
		body := keyJoinBody(`"roles":["access"],` + field)
		consoleCheck(t, h, consoleRequest("join", body, ""), 400)
		joinWithKey(t, h, key.Key, body, 400)
		issueConsoleKey(t, h, `{"name":"other","roles":["access"],`+field+`}`, 400)
		consoleCheck(t, h, changeRequest(`"roles":["service"],`+field), 400)
	}
}

func TestConsoleRelayChange(t *testing.T) {
	h := testConsole(t, nil)
	consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
	for _, v := range []string{"db", ""} {
		consoleAPI(t, h, "set", `{"name":"pc","relay":"`+v+`"}`, 200)
		consoleCheck(t, h, changeRequest(`"roles":["service"],"ports":[3129]`), 400)
		consoleCheck(t, h, changeRequest(`"roles":["service"],"exit_node":true,"exit_port":3129`), 400)
	}
	changePending(t, h, 0)
	j := submitConsoleChange(t, h, `"roles":["service"],"ports":[3128],"exit_node":true,"exit_port":8123`)
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 200)
	consoleAPI(t, h, "set", `{"name":"pc","relay":"db"}`, 200)
	snap := h.State.snapshot.Load()
	if d := snap.byAddr[snap.byName["pc"]]; d.relayPort != 3129 || d.exitPort != 8123 {
		t.Fatal("coexisting ports not preserved")
	}
}

func TestConsoleRelayFirstPort(t *testing.T) {
	for _, tc := range []struct {
		fields string
		want   uint16
	}{
		{"1,0,3129,,,0,,", 3130}, {"1,0,,,,1,,3129", 3130}, {"1,0,,,,0,,3129", 3130},
		{"1,0,3129|3131|3133,,,1,,3130", 3132}, {"0,1,,,,0,,", 0},
	} {
		cfg := newNetConfig(t)
		row := "nas," + testNetDigest + ",home,240.1.0.10," + tc.fields
		writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, testExitHeader+"\n"+row+"\n")
		h := testConsole(t, cfg)
		if tc.want == 0 {
			consoleAPI(t, h, "set", `{"name":"nas","relay":"*"}`, 400)
			continue
		}
		consoleAPI(t, h, "set", `{"name":"nas","relay":"*"}`, 200)
		loaded, err := parseNetDevices(strings.NewReader(netDeviceHeader+"\n"+row+",*,\n"), h.State.groups)
		if err != nil {
			t.Fatal(err)
		}
		for _, snap := range []*netSnapshot{loaded, h.State.snapshot.Load()} {
			if port := snap.byAddr[snap.byName["nas"]].relayPort; port != tc.want {
				t.Errorf("%s: got %d want %d", tc.fields, port, tc.want)
			}
		}
	}
}

const testRelaySession = "0123456789abcdef0123456789abcdef"

func TestNetRelayRejections(t *testing.T) {
	s := netTestState(t)
	h := &NetTunnelHandler{State: s}
	check := func(path string, values []string, want int) {
		t.Helper()
		req, _ := netTestRequest("nas")
		req.URL.Path = HTTPTunnelReverseTCPPathPrefix + path
		for _, v := range values {
			req.Header.Add("X-Liner-Relay-Session", v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want || w.Header().Get("X-Liner-Relay-Session") != "" {
			t.Errorf("%s %v: got %d want %d", path, values, w.Code, want)
		}
	}
	check("relay.liner/3129/", []string{testRelaySession}, 403)
	snap := netTestPublish(t, s, netRelayRows())
	for _, path := range []string{"relay.liner/22/", "relay.liner/3128/", "relay.liner/3130/", "exit.liner/3129/", "nas.liner/3129/", ".liner/3129/"} {
		check(path, []string{testRelaySession}, 403)
	}
	check("relay.liner/03129/", []string{testRelaySession}, 400)
	for _, values := range [][]string{
		nil, {""}, {testRelaySession, testRelaySession}, {strings.ToUpper(testRelaySession)},
		{testRelaySession[:31]}, {testRelaySession + "0"}, {testRelaySession[:31] + "g"}, {testRelaySession + "," + testRelaySession},
	} {
		check("relay.liner/3129/", values, 400)
	}
	// An existing reservation gives a deterministic status after header validation.
	d := snap.byAddr[snap.byName["nas"]]
	for port, path := range map[uint16]string{22: "nas.liner/22/", 3128: "exit.liner/3128/", 3129: "relay.liner/3129/"} {
		r, status := s.reserve(d, port, netip.Addr{}, nil)
		if status != 0 {
			t.Fatal(status)
		}
		if port == 3129 {
			check(path, []string{testRelaySession}, 409)
		} else {
			check(path, []string{"bad", "duplicate"}, 409)
		}
		s.finishHandshake(r, false)
	}
}

func TestNetRelayLifecycle(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24", Expose: true}
	writeNetFile(t, c.DeviceTable, netRelayRows())
	h := testConsole(t, cfg)
	s := h.State
	snap := s.snapshot.Load()
	nas := snap.byAddr[snap.byName["nas"]]
	box := snap.byAddr[snap.byName["box"]]
	service := netTestOnline(t, s, nas, 22)
	exit := netTestOnline(t, s, nas, 3128)
	r := netTestOnline(t, s, nas, 3129)
	other := netTestOnline(t, s, box, 8123)
	if s.services.Size() != 1 || s.exits.Size() != 1 || s.relays.Size() != 2 || !r.relay || r.exit {
		t.Fatal("registration tables not isolated")
	}
	if _, ok := s.exposedService(r.md.Address); ok {
		t.Fatal("relay exposed")
	}
	if md, ok := s.exposedService(service.md.Address); !ok || md != service.md {
		t.Fatal("service not exposed")
	}
	for _, addr := range []string{"relay.liner:3129", "nas.liner:3129", r.md.Address, "10.201.0.10:3129", "box.liner:8123"} {
		if got, _, _ := s.target(snap, nas, addr); got != nil {
			t.Errorf("relay accessible as %s", addr)
		}
	}
	if items := h.view("services").(consoleList[consoleService]).Items; len(items) != 1 || items[0].Name != "nas.liner:22" {
		t.Fatal("special port listed as service")
	}
	checkConsoleNames(t, h, "nas", [2]string{"nas.liner", "10.201.0.10"})
	consoleAPI(t, h, "set", `{"name":"nas","relay":"other"}`, 200)
	if got, ok := s.relays.Load("nas"); !ok || got != r || r.generation.Load() == nas.generation {
		t.Fatal("scope change did not update live relay")
	}
	snap = s.snapshot.Load()
	nas = snap.byAddr[nas.address]
	next := netTestOnline(t, s, nas, 3129)
	if got, _ := s.relays.Load("nas"); got != next || r.streams.Load() >= 0 {
		t.Fatal("same-key replacement failed")
	}
	s.wait(r, nil, nil, time.Minute)
	next.open = func(context.Context) (net.Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return a, nil
	}
	stream, err := next.Open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pending, status := s.reserve(nas, 3129, netip.Addr{}, nil)
	if status != 0 {
		t.Fatal(status)
	}
	consoleAPI(t, h, "set", `{"name":"nas","relay":""}`, 200)
	if s.finishHandshake(pending, true) {
		t.Fatal("stale handshake published")
	}
	draining := func(r *netRegistration) bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return r.element != nil
	}
	if _, ok := s.relays.Load("nas"); ok || !draining(next) {
		t.Fatal("withdrawn relay not draining")
	}
	if _, err := next.Open(t.Context()); !errors.Is(err, net.ErrClosed) {
		t.Fatal("opened after withdrawal")
	}
	select {
	case <-next.idle:
		t.Fatal("drained with active stream")
	default:
	}
	stream.Close()
	select {
	case <-next.idle:
	default:
		t.Fatal("did not drain")
	}
	s.wait(next, nil, nil, time.Minute)
	snap = s.snapshot.Load()
	nas = snap.byAddr[nas.address]
	if _, status := s.reserve(nas, 3129, netip.Addr{}, nil); status != 403 {
		t.Fatal(status)
	}
	if _, status := netTunnelPort(HTTPTunnelReverseTCPPathPrefix+"relay.liner/3129/", nas); status != 403 {
		t.Fatal(status)
	}
	if got, _ := s.exits.Load("nas"); got != exit {
		t.Fatal("withdrawal affected exit")
	}
	if got, _ := s.services.Load(service.md.Address); got != service {
		t.Fatal("withdrawal affected service")
	}
	consoleAPI(t, h, "set", `{"name":"box","relay":""}`, 200)
	if s.relays.Size() != 0 || !draining(other) {
		t.Fatal("custom relay port not detached")
	}
	s.wait(other, nil, nil, time.Minute)
	consoleAPI(t, h, "set", `{"name":"box","relay":"*"}`, 200)
	box = s.snapshot.Load().byAddr[box.address]
	if box.relayPort != 8123 {
		t.Fatal("regrant lost custom relay port")
	}
	other = netTestOnline(t, s, box, 8123)
	consoleAPI(t, h, "revoke", `{"name":"box"}`, 200)
	if s.relays.Size() != 0 || !draining(other) {
		t.Fatal("revocation left relay online")
	}
	s.wait(other, nil, nil, time.Minute)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.draining.Len() != 0 || len(s.occupied) != 0 {
		t.Fatal("leaked drain state")
	}
}

func TestNetRelayConcurrentRevoke(t *testing.T) {
	cfg := newNetConfig(t)
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netRelayRows())
	h := testConsole(t, cfg)
	s := h.State
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	r := netTestOnline(t, s, d, 3129)
	pending, status := s.reserve(d, 3129, netip.Addr{}, nil)
	if status != 0 {
		t.Fatal(status)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	defer wg.Wait()
	defer close(done)
	wg.Go(func() { s.wait(r, done, nil, time.Minute) })
	for range 3 {
		wg.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				h.view("devices")
				h.view("services")
				if rr, ok := s.relays.Load("nas"); ok {
					if rr != r || !rr.relay {
						t.Error("unexpected registration")
						return
					}
					rr.Open(t.Context())
				}
				runtime.Gosched()
			}
		})
	}
	for i := range 8 {
		consoleAPI(t, h, "set", fmt.Sprintf(`{"name":"nas","relay":"db%d"}`, i), 200)
	}
	consoleAPI(t, h, "revoke", `{"name":"nas"}`, 200)
	if s.finishHandshake(pending, true) || s.relays.Size() != 0 || r.streams.Load() >= 0 {
		t.Fatal("revoked relay still available")
	}
}

func TestNetRelayHTTP1(t *testing.T) {
	s := netTestState(t)
	netTestPublish(t, s, netRelayRows())
	server := httptest.NewTLSServer(netTestServer(s))
	defer server.Close()
	auth := base64.StdEncoding.EncodeToString([]byte("nas.liner:" + netTestToken))
	var previous *netRegistration
	for _, id := range []string{testRelaySession, strings.Repeat("b", 32)} {
		conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		fmt.Fprintf(conn, "GET %srelay.liner/3129/ HTTP/1.1\r\nHost: net.example.com\r\nAuthorization: Basic %s\r\nConnection: Upgrade\r\nUpgrade: reverse\r\nX-Liner-Relay-Session: %s\r\n\r\n", HTTPTunnelReverseTCPPathPrefix, auth, id)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 101 || resp.Header.Get("X-Tunnel-Listen") != "240.1.0.10:3129" || resp.Header.Get("X-Tunnel-Name") != "relay.liner:3129" || !slices.Equal(resp.Header.Values("X-Liner-Relay-Session"), []string{id}) {
			t.Fatal("incorrect H1 relay response", resp.StatusCode)
		}
		r := netTestWaitRelay(t, s, previous)
		if r.relaySession != id || previous != nil && previous.streams.Load() >= 0 {
			t.Fatal("incorrect H1 relay replacement")
		}
		previous = r
	}
}

func netTestWaitRelay(t *testing.T, s *netState, previous *netRegistration) *netRegistration {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if r, ok := s.relays.Load("nas"); ok && r != previous {
			return r
		}
		if time.Now().After(deadline) {
			t.Fatal("relay registration not published")
		}
		runtime.Gosched()
	}
}
