package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mileusna/useragent"
	"github.com/phuslu/log"
)

const (
	consoleAdminToken = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbba"
	consoleDisabled   = "ccccccccccccccccccccccccccccccccccccccccccccccccccca"
	consolePair       = "ddddddddddddddddddddddddddddddddddddddddddddddddddda"
)

func consoleDigest(s string) string { return fmt.Sprintf("0x%x", sha256.Sum256([]byte(s))) }

func testConsole(t *testing.T, cfg *Config) *HTTPWebConsoleHandler {
	t.Helper()
	if cfg == nil {
		cfg = newNetConfig(t)
	}
	c := cfg.Https[0].Web[0].Console
	writeNetFile(t, c.AdminTable, netAdminHeader+"\nalice,"+consoleDigest(consoleAdminToken)+",1\nbob,"+consoleDigest(consoleDisabled)+",0\n")
	s, _, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	h := &HTTPWebConsoleHandler{State: s, Config: c, ServerName: cfg.Https[0].ServerName[0], Transport: &http.Transport{}}
	if err = h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	return h
}

func consoleRequest(path, body, token string) *http.Request {
	method := "GET"
	if body != "" {
		method = "POST"
	}
	ctx := context.WithValue(context.Background(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443})
	req := httptest.NewRequestWithContext(ctx, method, "https://net.example.com/console/api/"+path, strings.NewReader(body))
	req.RequestURI = req.URL.RequestURI()
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	return req
}

func serveConsole(h *HTTPWebConsoleHandler, r *http.Request) *httptest.ResponseRecorder {
	server := &HTTPServerHandler{
		Hostnames:  []string{"net.example.com"},
		WebHandler: h, GeoResolver: &GeoResolver{},
		UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"": {}}}},
	}
	w := httptest.NewRecorder()
	server.ServeHTTP(w, r)
	return w
}

func consoleCheck(t *testing.T, h *HTTPWebConsoleHandler, r *http.Request, status int) string {
	t.Helper()
	w := serveConsole(h, r)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: got %d want %d, %.200s", r.URL.Path, w.Code, status, w.Body.String())
	}
	if status >= 400 {
		var resp consoleErrorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil || resp.Error.Code == "" || resp.Error.Message == "" {
			t.Fatal("invalid error response", err)
		}
		if status == 429 && (resp.Error.Code != "rate_limited" || resp.Error.RetryAfter < 1 || fmt.Sprint(resp.Error.RetryAfter) != w.Header().Get("Retry-After")) {
			t.Fatal("missing retry interval")
		}
	}
	return w.Body.String()
}

func consoleAPI(t *testing.T, h *HTTPWebConsoleHandler, path, body string, status int) string {
	t.Helper()
	return consoleCheck(t, h, consoleRequest(path, body, consoleAdminToken), status)
}

func consoleDecode(t *testing.T, b string) consoleJoinResult {
	t.Helper()
	var out consoleResult[consoleJoinResult]
	if err := json.Unmarshal([]byte(b), &out); err != nil {
		t.Fatal(err)
	}
	return out.Result
}

func consoleJoinBody() string {
	return fmt.Sprintf(`{"host":"client","roles":["service","access"],"ports":[80,22],"token_sha256":%q,"pairing_sha256":%q}`, consoleDigest(netTestToken), consoleDigest(consolePair))
}

func consoleSubmit(t *testing.T, h *HTTPWebConsoleHandler) string {
	t.Helper()
	j := consoleDecode(t, consoleCheck(t, h, consoleRequest("join", consoleJoinBody(), ""), 200))
	if j.Status != "pending" || len(j.ID) != 26 || len(j.Code) != 8 {
		t.Fatal("invalid join result")
	}
	return j.ID
}

func consoleApproval(id, name string) string {
	return fmt.Sprintf(`{"id":%q,"name":%q,"roles":["service"]}`, id, name)
}

func TestConsoleAuthAndRouting(t *testing.T) {
	h := testConsole(t, nil)
	for _, tt := range []struct {
		token  string
		status int
	}{{"", 401}, {netTestToken, 401}, {consoleDigest(consoleAdminToken), 401}, {consoleDisabled, 403}, {consoleAdminToken, 200}} {
		consoleCheck(t, h, consoleRequest("devices", "", tt.token), tt.status)
	}
	for _, a := range []string{"join", "set", "deny", "revoke", "approve"} {
		r := consoleRequest(a, "{}", "")
		r.TLS.HandshakeComplete = false
		if !strings.Contains(consoleCheck(t, h, r, 425), "too_early") {
			t.Fatal(a)
		}
	}
	for _, method := range []string{"CONNECT", "PUT", "HEAD"} {
		r := consoleRequest("devices", "", consoleAdminToken)
		r.Method = method
		r.Header.Set(":protocol", "websocket")
		consoleCheck(t, h, r, 404)
	}
	r := consoleRequest("devices", "", consoleAdminToken)
	r.URL.Path = "/debug/"
	consoleCheck(t, h, r, 404)
	r.URL.Path = "/console/"
	if !strings.Contains(consoleCheck(t, h, r, 200), "Web console login is not configured") {
		t.Fatal("missing CLI hint")
	}
	consoleAPI(t, h, "devices", "{}", 404)
	consoleAPI(t, h, "approve", `{"exit":true}`, 400)
	consoleAPI(t, h, "set", `{"name":"x","exit_port":3128}`, 400)
	consoleAPI(t, h, "deny", `{"id":"x"}{}`, 400)
	body := `{"id":"x"}`
	body += strings.Repeat(" ", 64<<10-len(body))
	consoleAPI(t, h, "deny", body, 404)
	consoleAPI(t, h, "deny", body+" ", 400)
	consoleAPI(t, h, "self", "", 401)
}

func TestConsoleJoin(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		var buf bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.TraceLevel, Writer: log.IOWriter{Writer: &buf}}
		defer func() { log.DefaultLogger = prev }()
		id := consoleSubmit(t, h)
		pending := consoleAPI(t, h, "pending", "", 200)
		if !strings.Contains(pending, id) || !strings.Contains(pending, "127.0.0.1") || strings.Contains(pending, "sha256") {
			t.Fatal(pending)
		}
		poll := func(status string) consoleJoinResult {
			t.Helper()
			time.Sleep(time.Second)
			j := consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200))
			if j.Status != status {
				t.Fatal(j.Status, status)
			}
			return j
		}
		consoleCheck(t, h, consoleRequest("join/"+id, "", netTestToken), 404)
		poll("pending")
		approve := fmt.Sprintf(`{"id":%q,"name":"pc","roles":["service"],"ports":[22],"allow":"@own"}`, id)
		consoleAPI(t, h, "approve", strings.Replace(approve, "[22]", "[23]", 1), 400)
		consoleAPI(t, h, "approve", approve, 200)
		consoleAPI(t, h, "deny", `{"id":"`+id+`"}`, 409)
		j := poll("approved")
		if j.Name != "pc" || j.Address != "240.128.0.1" || j.Group != "default" || j.Allow != "@own" || !slices.Equal(j.Ports, []uint16{22}) || !slices.Equal(j.Roles, []string{"service"}) || len(j.Groups) != 2 {
			t.Fatal("bad approval")
		}
		self := consoleRequest("self", "", "")
		self.SetBasicAuth("pc.liner", netTestToken)
		if got := consoleDecode(t, consoleCheck(t, h, self, 200)); got.Address != j.Address {
			t.Fatal("bad self")
		}
		snap := h.State.snapshot.Load()
		d := snap.byAddr[snap.byName["pc"]]
		reg := netTestOnline(t, h.State, d, 22)
		devices := consoleAPI(t, h, "devices", "", 200)
		if !strings.Contains(devices, `"online":true`) || !strings.Contains(devices, `"remote_ip":"127.0.0.1"`) {
			t.Fatal(devices)
		}
		if service := consoleAPI(t, h, "services", "", 200); !strings.Contains(service, "pc.liner:22") || !strings.Contains(service, j.Address+":22") {
			t.Fatal(service)
		}
		consoleAPI(t, h, "set", `{"name":"pc","allow":"@home"}`, 200)
		if _, ok := h.State.services.Load(reg.md.Address); !ok || strings.Contains(consoleAPI(t, h, "devices", "", 200), "last_auth") {
			t.Fatal("allow change disturbed service or retained last auth")
		}
		consoleAPI(t, h, "set", `{"name":"pc","address":"240.128.0.8"}`, 200)
		if j = poll("approved"); j.Address != "240.128.0.8" || j.Allow != "@home" {
			t.Fatal("stale grant")
		}
		if h.State.occupied[d.address] != 1 {
			t.Fatal("missing drain")
		}
		consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
		consoleCheck(t, h, self, 401)
		poll("expired")
		consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
		poll("expired")
		logs := buf.String()
		if !strings.Contains(logs, `"console_user":"alice"`) || !strings.Contains(logs, `"action":"approve"`) {
			t.Fatal("missing audit log")
		}
		for _, s := range []string{consoleAdminToken, consolePair, netTestToken, consoleDigest(netTestToken), consoleDigest(consolePair), base64.StdEncoding.EncodeToString([]byte("pc.liner:" + netTestToken))} {
			if strings.Contains(logs, s) {
				t.Fatal("credential in log")
			}
		}
	})
}

func TestConsoleDenyAndExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		id := consoleSubmit(t, h)
		consoleAPI(t, h, "deny", `{"id":"`+id+`"}`, 200)
		consoleAPI(t, h, "approve", consoleApproval(id, "pc"), 409)
		if consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200)).Status != "denied" {
			t.Fatal("not denied")
		}
		id = consoleSubmit(t, h)
		time.Sleep(10 * time.Minute)
		if consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200)).Status != "expired" {
			t.Fatal("not expired")
		}
		consoleAPI(t, h, "approve", consoleApproval(id, "pc"), 409)
		time.Sleep(11 * time.Minute)
		consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 404)
		if len(h.joins) != 0 {
			t.Fatal("stale joins")
		}
		time.Sleep(time.Minute)
		synctest.Wait()
		if h.invalid != 0 {
			t.Fatal("poll counter not reset")
		}
	})
}

func TestConsoleAnonymousLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		for _, body := range []string{"x", strings.Repeat("x", 8193)} {
			r := consoleRequest("join/bad", body, consolePair)
			r.Method = "GET"
			consoleCheck(t, h, r, 400)
		}
		join := func(ip int, body string, status int) string {
			t.Helper()
			r := consoleRequest("join", body, "")
			r.RemoteAddr = fmt.Sprintf("192.0.2.%d:123", ip)
			return consoleCheck(t, h, r, status)
		}
		var writers []*io.PipeWriter
		for i := range 32 {
			r := consoleRequest("join", "{}", "")
			r.RemoteAddr = fmt.Sprintf("198.51.100.%d:1234", i+1)
			reader, writer := io.Pipe()
			r.Body = reader
			writers = append(writers, writer)
			go func() {
				if w := serveConsole(h, r); w.Code != 400 {
					t.Errorf("blocked request: %d", w.Code)
				}
			}()
		}
		synctest.Wait()
		join(1, consoleJoinBody(), 429)
		for _, writer := range writers {
			writer.Close()
		}
		synctest.Wait()
		if h.active.Load() != 0 {
			t.Fatal("anonymous slots leaked")
		}
		time.Sleep(time.Minute)
		join(1, strings.Repeat(" ", 8193), 429)
		join(1, strings.Replace(consoleJoinBody(), "client", "bad.host", 1), 400)
		join(1, strings.Replace(consoleJoinBody(), "{", `{"exit":"gw",`, 1), 400)
		for range 7 {
			join(1, "{}", 400)
		}
		join(1, consoleJoinBody(), 429)
		time.Sleep(time.Minute)
		id := consoleDecode(t, join(1, consoleJoinBody(), 200)).ID
		consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200)
		consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 429)
		for range 118 {
			consoleCheck(t, h, consoleRequest("join/bad", "", consolePair), 404)
		}
		consoleCheck(t, h, consoleRequest("join/bad", "", consolePair), 429)
		for range 3 {
			join(1, consoleJoinBody(), 200)
		}
		join(1, consoleJoinBody(), 429)
		for i := range 55 {
			join(2+i/4, consoleJoinBody(), 200)
		}
		join(50, consoleJoinBody(), 429)
		time.Sleep(time.Minute)
		for i := range 5 {
			join(51+i, consoleJoinBody(), 200)
		}
		join(60, consoleJoinBody(), 429)
	})
}

func TestConsoleGlobalPollLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		for i := range 600 {
			r := consoleRequest("join/bad", "", consolePair)
			r.RemoteAddr = fmt.Sprintf("192.0.2.%d:123", 1+i/120)
			consoleCheck(t, h, r, 404)
		}
		consoleCheck(t, h, consoleRequest("join/bad", "", consolePair), 429)
		time.Sleep(time.Minute)
		synctest.Wait()
		consoleCheck(t, h, consoleRequest("join/"+consoleSubmit(t, h), "", consolePair), 200)
	})
}

func TestConsoleLimitDuringWrite(t *testing.T) {
	h := testConsole(t, nil)
	for range 10 {
		consoleCheck(t, h, consoleRequest("join", "{}", ""), 400)
	}
	h.State.writeMu.Lock()
	defer h.State.writeMu.Unlock()
	done := make(chan int, 1)
	go func() {
		done <- serveConsole(h, consoleRequest("join", consoleJoinBody(), "")).Code
	}()
	select {
	case code := <-done:
		if code != 429 {
			t.Fatalf("submission during write returned %d", code)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("rate limit blocked on writeMu")
	}
}

func TestConsoleGroupsExpose(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.Groups["work"] = HTTPConsoleGroup{Subnet: "240.2.0.0/24", Expose: true}
	h := testConsole(t, cfg)
	body := consoleAPI(t, h, "groups", "", 200)
	var out consoleList[struct {
		Name   string `json:"name"`
		Expose *bool  `json:"expose"`
	}]
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"default": false, "home": false, "work": true}
	for _, g := range out.Items {
		if expose, ok := want[g.Name]; !ok || g.Expose == nil || *g.Expose != expose {
			t.Fatal(body)
		}
		delete(want, g.Name)
	}
	if len(want) != 0 {
		t.Fatal("missing groups", want)
	}
}

func TestConsoleSetAndAllocate(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.Reserved["fixed"] = "240.128.0.1"
	c.Groups["tiny"] = HTTPConsoleGroup{Subnet: "240.2.0.0/30"}
	c.DefaultAllow = new("@own")
	h := testConsole(t, cfg)
	s := h.State
	s.occupied[netip.MustParseAddr("240.128.0.2")] = 2
	j := consoleDecode(t, consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "nas"), 200))
	if j.Address != "240.128.0.3" || j.Allow != "@own" || !slices.Equal(j.Ports, []uint16{22, 80}) {
		t.Fatal("bad allocation")
	}
	set := func(patch string, status int) string {
		t.Helper()
		return consoleAPI(t, h, "set", `{"name":"nas",`+patch+`}`, status)
	}
	set(`"allow":null,"ports":null`, 400)
	set(`"address":""`, 400)
	set(`"address":"240.128.0.1"`, 409)
	set(`"address":"240.128.0.2"`, 409)
	set(`"allow":"*|nas"`, 400)
	set(`"ports":[22,22]`, 400)
	set(`"ports":[22],"allow":null,"group":null`, 200)
	old := s.snapshot.Load()
	set(`"group":"home","ports":[80],"allow":"*"`, 400)
	if s.snapshot.Load() != old {
		t.Fatal("partial commit")
	}
	j = consoleDecode(t, set(`"address":"auto"`, 200))
	if j.Address != "240.128.0.4" || j.Allow != "@own" || !slices.Equal(j.Ports, []uint16{22}) {
		t.Fatal("bad patch")
	}
	b := set(`"group":"home","ports":[],"allow":""`, 200)
	if !strings.Contains(b, `"ports":[]`) || !strings.Contains(b, `"allow":""`) || !strings.Contains(b, "240.1.0.10") {
		t.Fatal(b)
	}
	set(`"address":"auto"`, 409)
	set(`"address":"240.1.0.1"`, 409)
	for _, name := range []string{"one", "two"} {
		body := strings.Replace(consoleApproval(consoleSubmit(t, h), name), "{", `{"group":"tiny",`, 1)
		consoleAPI(t, h, "approve", body, 200)
	}
	old = s.snapshot.Load()
	set(`"group":"tiny","allow":"*"`, 409)
	if s.snapshot.Load() != old {
		t.Fatal("changed group on failure")
	}
	if b := consoleAPI(t, h, "groups", "", 200); !strings.Contains(b, `"capacity":2,"used":2`) {
		t.Fatal(b)
	}
	set(`"group":"default"`, 200)
	if err := CheckNet(cfg); err != nil {
		t.Fatal(err)
	}
	reloaded, _, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	snap := reloaded.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	if d.address.String() != "240.128.0.3" || !d.allowTunnel || len(d.ports) != 0 || len(d.allowNames) != 0 {
		t.Fatal("incorrect persisted row")
	}
	data, err := os.ReadFile(c.DeviceTable)
	if err != nil || !bytes.HasPrefix(data, []byte(netDeviceHeader+"\n")) {
		t.Fatal("bad header")
	}
}

func TestConsoleConcurrentApprove(t *testing.T) {
	h := testConsole(t, nil)
	start := make(chan struct{})
	results := make(chan int, 2)
	for _, name := range []string{"pc", "phone"} {
		body := strings.Replace(consoleApproval(consoleSubmit(t, h), name), "{", `{"address":"240.128.0.13",`, 1)
		go func() {
			<-start
			results <- serveConsole(h, consoleRequest("approve", body, consoleAdminToken)).Code
		}()
	}
	close(start)
	a, b := <-results, <-results
	if min(a, b) != 200 || max(a, b) != 409 || len(h.State.snapshot.Load().byName) != 1 {
		t.Fatal(a, b)
	}
}

func TestConsoleWriteFailure(t *testing.T) {
	for _, which := range []string{"device", "admin", "directory"} {
		t.Run(which, func(t *testing.T) {
			h := testConsole(t, nil)
			path := h.Config.DeviceTable
			if which == "admin" {
				path = h.Config.AdminTable
			}
			old := h.State.snapshot.Load()
			id := consoleSubmit(t, h)
			if which == "directory" {
				if runtime.GOOS == "windows" || os.Geteuid() == 0 {
					t.Skip("requires unprivileged POSIX permissions")
				}
				dir := filepath.Dir(path)
				if err := os.Chmod(dir, 0500); err != nil {
					t.Fatal(err)
				}
				defer os.Chmod(dir, 0700)
			} else {
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				writeNetFile(t, path, "replacement")
			}
			if !strings.Contains(consoleAPI(t, h, "approve", consoleApproval(id, "pc"), 500), "internal") {
				t.Fatal("wrong error")
			}
			if h.State.snapshot.Load() != old || h.joins[id].status != "pending" {
				t.Fatal("mutation on failed write")
			}
			if which != "directory" {
				b, err := os.ReadFile(path)
				if err != nil || string(b) != "replacement" {
					t.Fatal("replacement was modified")
				}
			}
		})
	}
}

func TestConsoleRenameFailure(t *testing.T) {
	h := testConsole(t, nil)
	consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
	old, file := h.State.snapshot.Load(), h.State.deviceFile
	var tmp string
	h.State.writeMu.Lock()
	err := h.save(nil, func(src, dst string) error {
		tmp = src
		return os.ErrPermission
	})
	h.State.writeMu.Unlock()
	if err != os.ErrPermission || tmp == "" || h.State.snapshot.Load() != old || h.State.deviceFile != file {
		t.Fatal("failed rename changed state or returned wrong error", err)
	}
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Fatal("temporary table not removed", err)
	}
}

func TestConsoleOrigin(t *testing.T) {
	h := testConsole(t, nil)
	h.Config.TinyAuth = "login.example.com"
	for _, tt := range []struct {
		port   int
		origin string
	}{{443, "https://net.example.com"}, {8443, "https://net.example.com:8443"}} {
		ctx := context.WithValue(t.Context(), http.LocalAddrContextKey, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: tt.port})
		r := consoleRequest("devices", "", "").WithContext(ctx)
		r.Host = ""
		r.URL.Path, r.URL.RawQuery = "/console/", "a=b"
		w := serveConsole(h, r)
		want := "https://login.example.com/login?redirect_uri=" + url.QueryEscape(tt.origin+"/console/?a=b")
		if w.Code != 302 || w.Header().Get("Location") != want {
			t.Fatalf("redirect = %d %q, want %q", w.Code, w.Header().Get("Location"), want)
		}
		r = consoleRequest("deny", `{"id":"x"}`, consoleAdminToken).WithContext(ctx)
		r.Host = "net.example.com:9999"
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Origin", "https://"+r.Host)
		consoleCheck(t, h, r, 403)
		r.Header.Set("Origin", tt.origin)
		consoleCheck(t, h, r, 404)
	}
}

func TestConsoleTinyAuth(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/context/user" {
			t.Error("bad path")
		}
		switch r.Header.Get("Cookie") {
		case "tinyauth-session-x=empty":
			io.WriteString(w, `{"status":200,"auth":{"authenticated":true}}`)
		case "tinyauth-session-x=good":
			io.WriteString(w, `{"status":200,"auth":{"authenticated":true,"username":"alice"}}`)
		case "tinyauth-session-x=large":
			io.WriteString(w, `{"status":200,"auth":{"authenticated":true,"username":"alice"}}`+strings.Repeat(" ", 64<<10))
		case "tinyauth-session-x=pending":
			io.WriteString(w, `{"status":200,"auth":{"authenticated":true,"username":"alice"},"totp":{"pending":true}}`)
		case "tinyauth-session-x=no":
			io.WriteString(w, `{"status":200,"auth":{"authenticated":false,"username":"alice"}}`)
		case "tinyauth-session-x=other":
			io.WriteString(w, `{"status":200,"auth":{"authenticated":true,"username":"bob"}}`)
		default:
			http.Error(w, "private-tiny-response", 502)
		}
	}))
	defer server.Close()
	h := testConsole(t, nil)
	h.Config.TinyAuth = strings.TrimPrefix(server.URL, "https://")
	tr := server.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialTLS = func(string, string) (net.Conn, error) { return nil, net.ErrClosed }
	tr.DialTLSContext = func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }
	h.Transport = tr
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h.Transport.TLSClientConfig.InsecureSkipVerify || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("shared insecure transport")
	}
	if h.Transport.DialTLS != nil || h.Transport.DialTLSContext != nil || tr.DialTLS == nil || tr.DialTLSContext == nil {
		t.Fatal("incorrect TLS dialers")
	}
	tr.DialTLS, tr.DialTLSContext = nil, nil
	cookie := func(value string) *http.Request {
		r := consoleRequest("devices", "", "")
		r.Header.Set("Cookie", "tinyauth-session-x="+value)
		return r
	}
	for _, v := range []string{"empty", "pending", "no", "error", "large"} {
		if strings.Contains(consoleCheck(t, h, cookie(v), 401), "private-tiny-response") {
			t.Fatal("leak")
		}
	}
	r := cookie("good")
	r.AddCookie(&http.Cookie{Name: "tinyauth-session-y", Value: "good"})
	consoleCheck(t, h, r, 403)
	r = cookie("other")
	r.Header.Set("Authorization", "Bearer "+consoleAdminToken)
	consoleCheck(t, h, r, 403)
	r = cookie("good")
	r.Header.Set("Authorization", "Bearer "+consoleAdminToken)
	consoleCheck(t, h, r, 200)
	r.URL.Path = "/console/"
	b := consoleCheck(t, h, r, 200)
	if b != consoleHTML || len(b) >= 20000 || !strings.Contains(b, "textContent") || strings.Contains(b, "innerHTML") {
		t.Fatal("bad page")
	}
	r.Header.Del("Cookie")
	r.Header.Del("Authorization")
	if w := serveConsole(h, r); w.Code != 302 || !strings.HasPrefix(w.Header().Get("Location"), server.URL+"/login?redirect_uri=") {
		t.Fatal("bad redirect")
	}
	id := consoleSubmit(t, h)
	r = consoleRequest("deny", `{"id":"`+id+`"}`, "")
	r.Header.Set("Cookie", "tinyauth-session-x=good")
	consoleCheck(t, h, r, 403)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Origin", "https://another.example.com")
	consoleCheck(t, h, r, 403)
	r.Header.Set("Origin", "https://net.example.com")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	consoleCheck(t, h, r, 403)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	n := calls.Load()
	consoleCheck(t, h, r, 200)
	if calls.Load() != n+1 {
		t.Fatal("write used cache")
	}

	m := HTTPWebMiddlewareTinyAuth{Location: "/console/", Handler: netNotFound{}, TinyAuth: h.Config.TinyAuth, Transport: tr}
	if err := m.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	legacy := func(value string, status int) string {
		t.Helper()
		w := httptest.NewRecorder()
		m.ServeHTTP(w, cookie(value))
		if w.Code != status {
			t.Fatal(value, w.Code)
		}
		return w.Body.String()
	}
	n = calls.Load()
	legacy("empty", 404)
	legacy("empty", 404)
	if calls.Load() != n+1 {
		t.Fatal("legacy cache lost")
	}
	legacy("pending", 307)
	legacy("large", 404)
	if !strings.Contains(legacy("error", 502), "invaild tinyauth response: private-tiny-response") {
		t.Fatal("legacy error changed")
	}
	h.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	consoleCheck(t, h, cookie("good"), 401)
}

func TestConsoleConstraints(t *testing.T) {
	h := testConsole(t, nil)
	body := strings.Replace(consoleJoinBody(), `"service","access"`, `"service"`, 1)
	body = strings.Replace(body, "{", `{"name":"box","address":"240.128.0.30",`, 1)
	id := consoleDecode(t, consoleCheck(t, h, consoleRequest("join", body, ""), 200)).ID
	approve := consoleApproval(id, "box")
	consoleAPI(t, h, "approve", consoleApproval(id, "other"), 400)
	consoleAPI(t, h, "approve", strings.Replace(approve, "{", `{"address":"240.128.0.31",`, 1), 400)
	consoleAPI(t, h, "approve", strings.Replace(approve, "service", "access", 1), 400)
	j := consoleDecode(t, consoleAPI(t, h, "approve", strings.Replace(approve, "{", `{"ports":[],"allow":"",`, 1), 200))
	if j.Address != "240.128.0.30" || j.Ports == nil || len(j.Ports) > 0 || j.Allow != "" {
		t.Fatal("constraint lost")
	}
	consoleCheck(t, h, consoleRequest("join", body, ""), 200)
	if b := consoleAPI(t, h, "groups", "", 200); !strings.Contains(b, `"conflicts":["240.128.0.30"]`) {
		t.Fatal(b)
	}
	id = consoleSubmit(t, h)
	j = consoleDecode(t, consoleAPI(t, h, "approve", strings.Replace(consoleApproval(id, "client"), "service", "access", 1), 200))
	if j.Ports == nil || len(j.Ports) > 0 || j.Allow != "*" {
		t.Fatal("access approval")
	}
	h.State.accounts["retired"] = &netAccount{forcing: 3}
	if b := consoleAPI(t, h, "devices", "", 200); !strings.Contains(b, `"forcing":3`) {
		t.Fatal("missing forced closes after revoke")
	}
}

func TestConsolePrivateFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "token")
	f, err := createPrivateFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.WriteString("original"); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0600 {
			t.Fatalf("private file mode = %o", info.Mode().Perm())
		}
	}
	if f, err = createPrivateFile(path); err == nil {
		f.Close()
		t.Fatal("overwrote file")
	}
	b, err := os.ReadFile(path)
	if err != nil || string(b) != "original" {
		t.Fatal("lost original")
	}
}
