package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mileusna/useragent"
)

func TestCtlChangeLifecycle(t *testing.T) {
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	h := testConsole(t, nil)
	handler := &HTTPServerHandler{
		Hostnames: []string{"127.0.0.1"}, WebHandler: h, GeoResolver: &GeoResolver{},
		UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"Go-http-client/1.1": {}}}},
	}
	// Hold the first poll until the administrator responds.
	poll := make(chan string)
	resume := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/console/api/join/"); ok {
			select {
			case poll <- id:
			case <-r.Context().Done():
				return
			}
			select {
			case <-resume:
			case <-r.Context().Done():
				return
			}
		}
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	path := filepath.Join(dir, "node.yaml")
	ctl := func(args ...string) string {
		t.Helper()
		o := runCtl(srv, 5*time.Second, args...)
		o.check(t, 0)
		return o.out
	}
	refresh := []string{"join", "--refresh", srv.URL, path}
	pending := func() []consolePending {
		t.Helper()
		var items []consolePending
		if json.Unmarshal([]byte(ctl("list", "pending", "-o", "json")), &items) != nil {
			t.Fatal("invalid pending list")
		}
		return items
	}
	read := func() string { return string(must(os.ReadFile(path))) }
	request := func(args []string, change, deny bool, ports string) {
		t.Helper()
		done := make(chan ctlOutput, 1)
		go func() { done <- runCtl(srv, 5*time.Second, args...) }()
		select {
		case id := <-poll:
			rows := pending()
			if len(rows) != 1 || rows[0].ID != id || (rows[0].Current != nil) != change {
				t.Fatal("unexpected pending request")
			}
			if change {
				if rows[0].Type != "change" || rows[0].Current.Group != "home" || rows[0].Current.Allow != "@own" {
					t.Fatal("current grant missing from change")
				}
				if deny {
					ctl("deny", id, "--yes")
				} else {
					ctl("approve", id, "--name", "files", "--role", "service,access", "--port", ports)
				}
			} else {
				ctl("approve", id, "--name", "files", "--role", "service,access", "--group", "home", "--allow", "@own")
			}
			select {
			case resume <- struct{}{}:
			case <-time.After(5 * time.Second):
				t.Fatal("approval poll stopped")
			}
		case out := <-done:
			t.Fatalf("exited before approval: %d", out.exit)
		case <-time.After(6 * time.Second):
			t.Fatal("no approval poll")
		}
		if deny {
			(<-done).check(t, 7)
		} else {
			(<-done).check(t, 0)
		}
	}
	request([]string{"join", srv.URL, path, "--role", "service,access", "--port", "22"}, false, false, "")
	device := func() *netDevice {
		snap := h.State.snapshot.Load()
		return snap.byAddr[snap.byName["files"]]
	}
	original := device()
	change := append(slices.Clone(refresh), "--port", "22,80,8080", "--route", "10.1.0.0/24", "--exit-port", "8123")
	request(change, true, false, "22,80")
	if d := device(); d.address != original.address || d.password != original.password || d.exitPort != 8123 ||
		!slices.Equal(d.ports, []uint16{22, 80}) || !slices.Equal(d.allowNames, []string{"@own"}) {
		t.Fatal("partial approval changed identity or grant")
	}
	before := read()
	if !strings.Contains(before, "ports=22,80,8080") || strings.Contains(before, ".liner:8080") || !strings.Contains(before, "exit.liner:8123") {
		t.Fatal("declaration and partial grant not distinguished")
	}
	request(change, true, true, "")
	if read() != before {
		t.Fatal("denial changed configuration")
	}
	ctl(append(refresh, "--port", "22", "--route=")...)
	if d := device(); d.hasExit() || d.exitPort != 8123 || !slices.Equal(d.ports, []uint16{22}) || len(pending()) != 0 {
		t.Fatal("shrink did not take effect directly")
	}
	ctl(append(refresh, "--role", "access")...)
	ctl(refresh...)
	if d := device(); d.password != original.password || d.allowTunnel || !d.allowProxy || strings.Contains(read(), "tunnel:") || !strings.Contains(read(), "exit_port=8123") {
		t.Fatal("service withdrawal or subsequent refresh changed identity or lost the fixed port")
	}
}
