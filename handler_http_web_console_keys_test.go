package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phuslu/log"
)

const consolePCKey = `{"name":"pc","roles":["service","access"],"ports":[22,80]}`

// A failed status check on the issuance endpoint must not print a key.
func checkKeyRequest(t *testing.T, h *HTTPWebConsoleHandler, r *http.Request, status int) string {
	t.Helper()
	w := serveConsole(h, r)
	if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s: got %d, want %d with no-store", r.Method, r.URL.Path, w.Code, status)
	}
	b := w.Body.String()
	if (status != 200 || r.Method != "POST" || r.URL.Path != "/console/api/keys") &&
		(strings.Contains(b, "lj_") || strings.Contains(b, `"key":`)) {
		t.Fatal("key disclosed outside issuance")
	}
	return b
}

func issueConsoleKey(t *testing.T, h *HTTPWebConsoleHandler, body string, status int) consoleKeyResult {
	t.Helper()
	b := checkKeyRequest(t, h, consoleRequest("keys", body, consoleAdminToken), status)
	if status != 200 {
		return consoleKeyResult{}
	}
	var out consoleResult[consoleKeyResult]
	if json.Unmarshal([]byte(b), &out) != nil || !regexp.MustCompile(`^lj_[a-z2-7]{52}$`).MatchString(out.Result.Key) ||
		!regexp.MustCompile(`^k_[a-z2-7]{8}$`).MatchString(out.Result.ID) {
		t.Fatal("invalid key or public ID")
	}
	return out.Result
}

func listConsoleKeys(t *testing.T, h *HTTPWebConsoleHandler) []consoleKeyInfo {
	t.Helper()
	b := checkKeyRequest(t, h, consoleRequest("keys", "", consoleAdminToken), 200)
	var out consoleList[consoleKeyInfo]
	if json.Unmarshal([]byte(b), &out) != nil || out.Items == nil || strings.Contains(b, "sha256") {
		t.Fatal("invalid key list")
	}
	return out.Items
}

func keyJoinRequest(key, body string) *http.Request {
	r := consoleRequest("join", body, "")
	r.Header.Set("X-Liner-Join-Key", key)
	return r
}

func keyJoinBody(fields string) string {
	return fmt.Sprintf(`{"host":"client","token_sha256":%q,"pairing_sha256":%q,%s}`, consoleDigest(netTestToken), consoleDigest(consolePair), fields)
}

func keyJoinID(t *testing.T, b string) string {
	t.Helper()
	j := consoleDecode(t, b)
	if j.Status != "approved" || len(j.ID) != 26 || strings.Contains(b, `"code"`) || j.ConsoleGrant != nil {
		t.Fatal("expected approval ID without code or grant")
	}
	return j.ID
}

func joinWithKey(t *testing.T, h *HTTPWebConsoleHandler, key, body string, status int) string {
	t.Helper()
	b := checkKeyRequest(t, h, keyJoinRequest(key, body), status)
	if status != 200 {
		return ""
	}
	return keyJoinID(t, b)
}

func pollKeyGrant(t *testing.T, h *HTTPWebConsoleHandler, id string) *ConsoleGrant {
	t.Helper()
	j := consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200))
	if j.Status != "approved" || j.ConsoleGrant == nil {
		t.Fatal("missing approved grant")
	}
	return j.ConsoleGrant
}

func TestConsoleKeyAuth(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, consolePCKey, 200)
	revoke := `{"id":"` + k.ID + `"}`
	for _, tt := range []struct{ path, body string }{
		{"keys", ""}, {"keys", consolePCKey}, {"keys/revoke", revoke},
	} {
		for _, token := range []string{"", netTestToken, k.Key} {
			checkKeyRequest(t, h, consoleRequest(tt.path, tt.body, token), 401)
		}
		checkKeyRequest(t, h, consoleRequest(tt.path, tt.body, consoleDisabled), 403)
		if tt.body != "" {
			r := consoleRequest(tt.path, tt.body, consoleAdminToken)
			r.TLS.HandshakeComplete = false
			checkKeyRequest(t, h, r, 425)
			r = consoleRequest(tt.path, tt.body, consoleAdminToken)
			r.Header.Set("Origin", "https://other.example.com")
			checkKeyRequest(t, h, r, 403)
		}
	}
	consoleAPI(t, h, "keys/revoke", "", 404)
	body := consoleJoinBody()
	for _, field := range []string{`"group":"home"`, `"key":"` + k.Key + `"`} {
		checkKeyRequest(t, h, consoleRequest("join", "{"+field+","+body[1:], ""), 400)
	}
	joinWithKey(t, h, k.ID, body, 403)
	joinWithKey(t, h, "", body, 400)
	r := keyJoinRequest(k.Key, body)
	r.Header.Add("X-Liner-Join-Key", k.Key)
	checkKeyRequest(t, h, r, 400)
	r = keyJoinRequest(k.Key, body)
	r.SetBasicAuth("pc.liner", netTestToken)
	checkKeyRequest(t, h, r, 400)
	r = keyJoinRequest(k.Key, body)
	r.TLS.HandshakeComplete = false
	checkKeyRequest(t, h, r, 425)
	r = keyJoinRequest(k.Key, body)
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	checkKeyRequest(t, h, r, 403)
	id := joinWithKey(t, h, k.Key, body, 200)
	checkKeyRequest(t, h, consoleRequest("join/"+id, "", k.Key), 404)
	self := consoleRequest("self", "", "")
	self.SetBasicAuth("pc.liner", netTestToken)
	consoleCheck(t, h, self, 200)
	self = consoleRequest("self", "", "")
	self.SetBasicAuth("pc.liner", k.Key)
	checkKeyRequest(t, h, self, 401)
	r = consoleRequest("keys", "", "")
	r.SetBasicAuth("pc.liner", netTestToken)
	checkKeyRequest(t, h, r, 401)
}

func TestConsoleKeyIssue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		for _, body := range []string{
			`{"roles":["access"]}`, `{"name":"exit","roles":["access"]}`,
			`{"name":"pc","roles":["admin"]}`, `{"name":"pc","roles":["access"],"group":"missing"}`,
			`{"name":"pc","roles":["access"],"allow":"*|pc"}`, `{"name":"pc","roles":["access"],"address":"240.1.0.1"}`,
			`{"name":"pc","roles":["service"],"ports":[22,22]}`, `{"name":"pc","roles":["access"],"exit_node":true}`,
			`{"name":"pc","roles":["service"],"ports":[8080],"exit_node":true,"exit_port":8080}`,
			`{"name":"pc","roles":["service"],"routes":["127.0.0.0/8"]}`,
			`{"name":"pc","roles":["service"],"routes":["10.0.0.0/24","10.0.0.0/25"]}`,
		} {
			issueConsoleKey(t, h, body, 400)
		}
		for _, ttl := range []string{"1d", "0s", "-1h"} {
			issueConsoleKey(t, h, `{"ttl":"`+ttl+`",`+consolePCKey[1:], 400)
		}
		if len(listConsoleKeys(t, h)) != 0 {
			t.Fatal("invalid issuance created keys")
		}
		k := issueConsoleKey(t, h, `{"name":"gw","group":"home","address":"240.1.0.9","roles":["service"],"ports":[22],"allow":"@own","routes":["10.0.0.0/24"],"exit_node":true,"exit_port":8888}`, 200)
		keys := listConsoleKeys(t, h)
		if len(keys) != 1 || keys[0].ID != k.ID || !k.Expires.Equal(time.Now().Add(time.Hour)) {
			t.Fatal("missing issued key or wrong default lifetime")
		}
		for _, info := range []consoleKeyInfo{k.consoleKeyInfo, keys[0]} {
			if info.Name != "gw" || info.Address != "240.1.0.9" || info.Group != "home" || info.Allow != "@own" ||
				!slices.Equal(info.Roles, []string{"service"}) || !slices.Equal(info.Ports, []uint16{22}) ||
				!slices.Equal(info.Routes, []string{"10.0.0.0/24"}) || !info.ExitNode || info.ExitPort != 8888 ||
				!info.Expires.Equal(k.Expires) || info.Used || info.Revoked {
				t.Fatal("wrong key bindings or state")
			}
		}
	})
}

func TestConsoleKeyWriteRetry(t *testing.T) {
	cfg := newNetConfig(t)
	cfg.Https[0].Web[0].Console.DefaultAllow = new("@own")
	h := testConsole(t, cfg)
	k := issueConsoleKey(t, h, `{"address":"240.128.0.1",`+consolePCKey[1:], 200)
	path := h.Config.DeviceTable
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	joinWithKey(t, h, k.Key, consoleJoinBody(), 500)
	if err := os.Rename(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if keys := listConsoleKeys(t, h); len(keys) != 1 || keys[0].Used {
		t.Fatal("failed write consumed key")
	}
	for _, action := range []string{"devices", "pending"} {
		if !strings.Contains(consoleAPI(t, h, action, "", 200), `"items":[]`) {
			t.Fatalf("failed write changed %s", action)
		}
	}
	issueConsoleKey(t, h, `{"name":"other","roles":["access"],"address":"240.128.0.1"}`, 409)
	id := joinWithKey(t, h, k.Key, consoleJoinBody(), 200)
	if g := pollKeyGrant(t, h, id); g.Name != "pc" || g.Address != "240.128.0.1" || g.Allow != "@own" {
		t.Fatal("retry lost reservation or default access scope")
	}
	h = testConsole(t, cfg)
	self := consoleRequest("self", "", "")
	self.SetBasicAuth("pc.liner", netTestToken)
	if j := consoleDecode(t, consoleCheck(t, h, self, 200)); j.ConsoleGrant == nil || j.Address != "240.128.0.1" {
		t.Fatal("retry did not persist device")
	}
}

func TestConsoleKeyLogs(t *testing.T) {
	h := testConsole(t, nil)
	var buf bytes.Buffer
	prev := log.DefaultLogger
	log.DefaultLogger = log.Logger{Level: log.TraceLevel, Writer: log.IOWriter{Writer: &buf}}
	defer func() { log.DefaultLogger = prev }()
	k := issueConsoleKey(t, h, consolePCKey, 200)
	joinWithKey(t, h, k.Key, consoleJoinBody(), 200)
	other := issueConsoleKey(t, h, `{"name":"other","roles":["access"]}`, 200)
	consoleAPI(t, h, "keys/revoke", `{"id":"`+other.ID+`"}`, 200)
	joinWithKey(t, h, other.Key, consoleJoinBody(), 403)
	checkKeyRequest(t, h, consoleRequest("keys", "", consoleDisabled), 403)
	text := buf.String()
	for _, id := range []string{k.ID, other.ID} {
		if strings.Count(text, `"key_id":"`+id+`"`) < 2 {
			t.Fatal("missing public key ID in management logs")
		}
	}
	for _, secret := range []string{k.Key, other.Key, consoleAdminToken, consoleDisabled, consolePair, netTestToken} {
		if strings.Contains(text, secret) || strings.Contains(text, base64.RawStdEncoding.EncodeToString([]byte(secret))) {
			t.Fatal("credential in management logs")
		}
	}
}

func TestConsoleKeyReplay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		k := issueConsoleKey(t, h, `{"ttl":"30s",`+consolePCKey[1:], 200)
		body := consoleJoinBody()
		id := joinWithKey(t, h, k.Key, body, 200)
		consoleAPI(t, h, "set", `{"name":"pc","address":"240.128.0.8","ports":[22]}`, 200)
		before, err := os.Stat(h.Config.DeviceTable)
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(9*time.Minute + 59*time.Second)
		if joinWithKey(t, h, k.Key, body, 200) != id {
			t.Fatal("lost retry ID before pickup expired")
		}
		if after, err := os.Stat(h.Config.DeviceTable); err != nil || !os.SameFile(before, after) {
			t.Fatal("retry rewrote device table")
		}
		if g := pollKeyGrant(t, h, id); g.Address != "240.128.0.8" || !slices.Equal(g.Ports, []uint16{22}) {
			t.Fatal("retry returned stale grant")
		}
		time.Sleep(time.Second)
		if j := consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200)); j.Status != "expired" {
			t.Fatal("retry extended pickup window")
		}
	})
}

func TestConsoleKeyUsedAfterSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testConsole(t, nil)
		k := issueConsoleKey(t, h, consolePCKey, 200)
		id := joinWithKey(t, h, k.Key, consoleJoinBody(), 200)
		consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
		time.Sleep(21 * time.Minute)
		consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 404)
		joinWithKey(t, h, k.Key, consoleJoinBody(), 409)
		if keys := listConsoleKeys(t, h); len(keys) != 1 || !keys[0].Used {
			t.Fatal("sweep restored spent key")
		}
		issueConsoleKey(t, h, consolePCKey, 200)
	})
}

func TestConsoleKeyReservations(t *testing.T) {
	h := testConsole(t, nil)
	const reserved = `{"name":"pc","roles":["service","access"],"ports":[22,80],"address":"240.128.0.1"}`
	issueConsoleKey(t, h, strings.Replace(reserved, "240.128.0.1", "240.128.0.10", 1), 409)
	k := issueConsoleKey(t, h, reserved, 200)
	issueConsoleKey(t, h, consolePCKey, 409)
	other := strings.Replace(reserved, "pc", "other", 1)
	issueConsoleKey(t, h, other, 409)

	body := consoleApproval(consoleSubmit(t, h), "server")
	consoleAPI(t, h, "approve", `{"address":"240.128.0.1",`+body[1:], 409)
	if j := consoleDecode(t, consoleAPI(t, h, "approve", body, 200)); j.ConsoleGrant == nil || j.Address != "240.128.0.2" {
		t.Fatal("auto allocation did not skip key")
	}
	consoleAPI(t, h, "set", `{"name":"server","address":"240.128.0.1"}`, 409)
	draining := strings.Replace(other, "240.128.0.1", "240.128.0.2", 1)
	issueConsoleKey(t, h, draining, 409)
	snap := h.State.snapshot.Load()
	reg := netTestOnline(t, h.State, snap.byAddr[snap.byName["server"]], 22)
	if j := consoleDecode(t, consoleAPI(t, h, "set", `{"name":"server","address":"auto"}`, 200)); j.ConsoleGrant == nil || j.Address != "240.128.0.3" {
		t.Fatal("automatic move did not skip key")
	}
	issueConsoleKey(t, h, draining, 409)
	h.State.wait(reg, nil, nil, time.Minute)
	issueConsoleKey(t, h, draining, 200)

	free := issueConsoleKey(t, h, strings.Replace(consolePCKey, "pc", "client", 1), 200)
	joinWithKey(t, h, free.Key, `{"address":"240.128.0.1",`+consoleJoinBody()[1:], 409)
	id := joinWithKey(t, h, free.Key, consoleJoinBody(), 200)
	if g := pollKeyGrant(t, h, id); g.Address != "240.128.0.4" {
		t.Fatal("automatic key join used reserved address")
	}
	id = joinWithKey(t, h, k.Key, consoleJoinBody(), 200)
	if g := pollKeyGrant(t, h, id); g.Address != "240.128.0.1" {
		t.Fatal("bound address not transferred")
	}
	consoleAPI(t, h, "set", `{"name":"server","address":"240.128.0.1"}`, 409)
	consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
	consoleAPI(t, h, "set", `{"name":"server","address":"240.128.0.1"}`, 200)
}

func TestConsoleKeyNameConflict(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, consolePCKey, 200)
	consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
	joinWithKey(t, h, k.Key, consoleJoinBody(), 409)
	if keys := listConsoleKeys(t, h); len(keys) != 1 || keys[0].Used {
		t.Fatal("name conflict spent key")
	}
	consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
	joinWithKey(t, h, k.Key, consoleJoinBody(), 200)
	issueConsoleKey(t, h, consolePCKey, 409)
}

func TestConsoleKeyRelease(t *testing.T) {
	for _, action := range []string{"revoke", "expire", "restart"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := newNetConfig(t)
				h := testConsole(t, cfg)
				body := `{"ttl":"1m30s","address":"240.128.0.1",` + consolePCKey[1:]
				k := issueConsoleKey(t, h, body, 200)
				if !k.Expires.Equal(time.Now().Add(90 * time.Second)) {
					t.Fatal("custom lifetime ignored")
				}
				switch action {
				case "revoke":
					consoleAPI(t, h, "keys/revoke", `{"id":"`+k.ID+`"}`, 200)
					if keys := listConsoleKeys(t, h); len(keys) != 1 || !keys[0].Revoked || keys[0].Used {
						t.Fatal("wrong revoked state")
					}
				case "expire":
					time.Sleep(89 * time.Second)
					issueConsoleKey(t, h, body, 409)
					time.Sleep(time.Second)
				case "restart":
					h = testConsole(t, cfg)
					if len(listConsoleKeys(t, h)) != 0 {
						t.Fatal("keys survived restart")
					}
				}
				// Ordinary approval must also release expired reservations.
				approval := consoleApproval(consoleSubmit(t, h), "server")
				if j := consoleDecode(t, consoleAPI(t, h, "approve", approval, 200)); j.ConsoleGrant == nil || j.Address != "240.128.0.1" {
					t.Fatal("reservation not released")
				}
				consoleAPI(t, h, "revoke", `{"name":"server"}`, 200)
				next := issueConsoleKey(t, h, body, 200)
				if next.ID == k.ID || next.Key == k.Key {
					t.Fatal("reissued same key or ID")
				}
				joinWithKey(t, h, k.Key, consoleJoinBody(), 403)
				joinWithKey(t, h, next.Key, consoleJoinBody(), 200)
			})
		})
	}
}

func TestConsoleKeyConcurrentRevoke(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, consolePCKey, 200)
	start := make(chan struct{})
	revoke := make(chan int, 1)
	go func() {
		<-start
		revoke <- serveConsole(h, consoleRequest("keys/revoke", `{"id":"`+k.ID+`"}`, consoleAdminToken)).Code
	}()
	close(start)
	w := serveConsole(h, keyJoinRequest(k.Key, consoleJoinBody()))
	status := <-revoke
	keys := listConsoleKeys(t, h)
	if len(keys) != 1 || keys[0].Used == keys[0].Revoked {
		t.Fatal("consumption and revocation must be mutually exclusive")
	}
	switch {
	case w.Code == 200 && status == 409 && keys[0].Used:
		pollKeyGrant(t, h, keyJoinID(t, w.Body.String()))
	case w.Code == 403 && status == 200 && keys[0].Revoked:
		if !strings.Contains(consoleAPI(t, h, "devices", "", 200), `"items":[]`) {
			t.Fatal("revoked key created a device")
		}
	default:
		t.Fatalf("join %d, revoke %d, used %t", w.Code, status, keys[0].Used)
	}
}

func TestConsoleKeyInvalidDeclaration(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, `{"name":"gw","group":"home","address":"240.1.0.8","roles":["service"],"ports":[22,3128],"routes":["10.0.0.0/24"],"exit_port":8888,"allow":"@home"}`, 200)
	const fields = `"roles":["service"],"ports":[3128],"routes":["10.0.0.128/25"]`
	for _, bad := range []string{
		`"allow":"*",` + fields, `"name":"bad name",` + fields, `"address":"bad",` + fields,
		`"roles":["service"],"ports":[22],"exit_port":8080`,
	} {
		joinWithKey(t, h, k.Key, keyJoinBody(bad), 400)
	}
}

func TestConsoleKeyBindings(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, `{"name":"gw","group":"home","address":"240.1.0.8","roles":["service"],"ports":[22,3128],"routes":["10.0.0.0/24"],"exit_port":8888,"allow":"@home"}`, 200)
	const fields = `"roles":["service"],"ports":[3128],"routes":["10.0.0.128/25"]`
	for _, bad := range []string{
		`"name":"other",` + fields, `"group":"default",` + fields, `"address":"240.1.0.9",` + fields,
		`"exit_port":8080,` + fields, `"exit_node":true,` + fields,
		strings.Replace(fields, `"service"`, `"service","access"`, 1),
		strings.Replace(fields, "3128", "22,80", 1),
		strings.Replace(fields, "3128", "22,8888", 1),
		strings.Replace(fields, "10.0.0.128/25", "10.0.0.0/23", 1),
	} {
		joinWithKey(t, h, k.Key, keyJoinBody(bad), 403)
	}
	id := joinWithKey(t, h, k.Key, keyJoinBody(fields), 200)
	g := pollKeyGrant(t, h, id)
	if g.Name != "gw" || g.Group != "home" || g.Address != "240.1.0.8" || g.Allow != "@home" ||
		!slices.Equal(g.Roles, []string{"service"}) || !slices.Equal(g.Ports, []uint16{3128}) ||
		!slices.Equal(g.Routes, []string{"10.0.0.128/25"}) || g.ExitNode || g.ExitPort != 8888 {
		t.Fatal("wrong bound values or capability intersection")
	}
}

func TestConsoleKeyExitSubset(t *testing.T) {
	for _, tt := range []struct {
		name, fields string
		exit         bool
		port         uint16
		routes       []string
	}{
		{"service", `"ports":[22]`, false, 0, nil},
		{"route", `"routes":["10.0.0.0/24"]`, false, 8888, []string{"10.0.0.0/24"}},
		{"full", `"exit_node":true,"exit_port":8888`, true, 8888, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newNetConfig(t)
			h := testConsole(t, cfg)
			k := issueConsoleKey(t, h, `{"name":"gw","roles":["service","access"],"ports":[22,80],"routes":["10.0.0.0/25","10.0.0.128/25"],"exit_node":true,"exit_port":8888,"allow":""}`, 200)
			body := keyJoinBody(`"name":"gw","group":"default","address":"240.128.0.8","roles":["service"],` + tt.fields)
			g := pollKeyGrant(t, h, joinWithKey(t, h, k.Key, body, 200))
			if !slices.Equal(g.Roles, []string{"service"}) || g.Allow != "" || g.Address != "240.128.0.8" ||
				g.ExitNode != tt.exit || g.ExitPort != tt.port || !slices.Equal(g.Routes, tt.routes) {
				t.Fatal("granted undeclared capabilities or lost declared exit")
			}
			h = testConsole(t, cfg)
			self := consoleRequest("self", "", "")
			self.SetBasicAuth("gw.liner", netTestToken)
			j := consoleDecode(t, consoleCheck(t, h, self, 200))
			if j.ConsoleGrant == nil || j.ExitPort != tt.port || j.ExitNode != tt.exit || !slices.Equal(j.Routes, tt.routes) {
				t.Fatal("wrong persisted exit")
			}
		})
	}
}

func TestConsoleKeyRouteConflict(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, `{"name":"gw","roles":["service"],"routes":["10.0.0.0/24"]}`, 200)
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["10.0.0.0/25"]`, 200)
	consoleAPI(t, h, "approve", consoleApproval(id, "other"), 200)
	body := keyJoinBody(`"roles":["service"],"routes":["10.0.0.0/24"]`)
	joinWithKey(t, h, k.Key, body, 409)
	id = joinWithKey(t, h, k.Key, strings.Replace(body, "10.0.0.0/24", "10.0.0.128/25", 1), 200)
	if g := pollKeyGrant(t, h, id); g.ExitPort != 3128 || !slices.Equal(g.Routes, []string{"10.0.0.128/25"}) {
		t.Fatal("lost route retry or default exit port")
	}
}

func TestConsoleKeyConcurrentReservation(t *testing.T) {
	h := testConsole(t, nil)
	body := consoleApproval(consoleSubmit(t, h), "server")
	approve := consoleRequest("approve", `{"address":"240.128.0.1",`+body[1:], consoleAdminToken)
	create := consoleRequest("keys", `{"address":"240.128.0.1",`+consolePCKey[1:], consoleAdminToken)
	start := make(chan struct{})
	issued := make(chan int, 1)
	go func() {
		<-start
		issued <- serveConsole(h, create).Code
	}()
	close(start)
	w := serveConsole(h, approve)
	status := <-issued
	keys := listConsoleKeys(t, h)
	switch {
	case w.Code == 409 && status == 200:
		if len(keys) != 1 || keys[0].Address != "240.128.0.1" {
			t.Fatal("missing winning reservation")
		}
		if j := consoleDecode(t, consoleAPI(t, h, "approve", body, 200)); j.ConsoleGrant == nil || j.Address != "240.128.0.2" {
			t.Fatal("approval retry ignored reservation")
		}
	case w.Code == 200 && status == 409:
		if j := consoleDecode(t, w.Body.String()); j.ConsoleGrant == nil || j.Address != "240.128.0.1" || len(keys) != 0 {
			t.Fatal("approval did not exclusively claim address")
		}
	default:
		t.Fatalf("approve %d, issue %d", w.Code, status)
	}
}

func TestConsoleKeyConcurrentJoin(t *testing.T) {
	h := testConsole(t, nil)
	k := issueConsoleKey(t, h, consolePCKey, 200)
	bodies := []string{consoleJoinBody(), keyJoinBody(`"roles":["service","access"],"ports":[22]`)}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var results [6]*httptest.ResponseRecorder
	for i := range results {
		r := keyJoinRequest(k.Key, bodies[i%2])
		wg.Go(func() {
			<-start
			results[i] = serveConsole(h, r)
		})
	}
	close(start)
	wg.Wait()
	winner := 0
	if results[0].Code == 409 {
		winner = 1
	}
	var id string
	for i, w := range results {
		if i%2 != winner {
			if w.Code != 409 {
				t.Fatalf("competing declaration got %d, want 409", w.Code)
			}
			continue
		}
		if w.Code != 200 {
			t.Fatalf("winning declaration got %d, want 200", w.Code)
		}
		got := keyJoinID(t, w.Body.String())
		if id != "" && id != got {
			t.Fatal("identical requests got different IDs")
		}
		id = got
	}
	g := pollKeyGrant(t, h, id)
	if g.Name != "pc" || !slices.Equal(g.Ports, [][]uint16{{22, 80}, {22}}[winner]) {
		t.Fatal("wrong winning declaration")
	}
	body := bodies[winner]
	for _, changed := range []string{
		bodies[1-winner], strings.Replace(body, "client", "other", 1),
		strings.Replace(body, consoleDigest(consolePair), consoleDigest(consoleDisabled), 1),
		strings.Replace(body, consoleDigest(netTestToken), consoleDigest(consoleDisabled), 1),
	} {
		joinWithKey(t, h, k.Key, changed, 409)
	}
	if keys := listConsoleKeys(t, h); len(keys) != 1 || !keys[0].Used || keys[0].Revoked {
		t.Fatal("unexpected key state after consumption")
	}
	var devices consoleList[consoleDevice]
	if json.Unmarshal([]byte(consoleAPI(t, h, "devices", "", 200)), &devices) != nil ||
		len(devices.Items) != 1 || devices.Items[0].Name != g.Name || devices.Items[0].Address != g.Address {
		t.Fatal("concurrent join did not publish exactly one device")
	}
	if !strings.Contains(consoleAPI(t, h, "pending", "", 200), `"items":[]`) {
		t.Fatal("key join created pending approval")
	}
}
