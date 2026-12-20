package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mileusna/useragent"
)

func TestCtlKeyLifecycle(t *testing.T) {
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	h := testConsole(t, nil)
	handler := &HTTPServerHandler{
		Hostnames: []string{"127.0.0.1"}, WebHandler: h, GeoResolver: &GeoResolver{},
		UserAgentMap: &CachingMap[string, useragent.UserAgent]{maps: [2]map[string]useragent.UserAgent{{"Go-http-client/1.1": {}}}},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		join := r.URL.Path == "/console/api/join"
		if (r.Header.Get("X-Liner-Join-Key") != "") != join || join && r.Header.Get("Authorization") != "" {
			t.Error("incorrect credential scope")
		}
		handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	key := filepath.Join(dir, "gw.key")
	path := filepath.Join(dir, "gw.yaml")
	create := runCtl(srv, 0, "key", "create", "--name", "gw", "--group", "home", "--address", "240.1.0.20",
		"--role", "service", "--route", "10.0.0.0/24", "--exit", "--exit-port", "8123", "--out", key)
	if create.exit != 0 {
		t.Fatal("key creation failed")
	}
	secret := strings.TrimSpace(string(must(os.ReadFile(key))))
	create.check(t, 0, secret)
	list := func() consoleKeyInfo {
		t.Helper()
		out := runCtl(srv, 0, "list", "keys", "-o", "json")
		out.check(t, 0, secret)
		var keys []consoleKeyInfo
		if json.Unmarshal([]byte(out.out), &keys) != nil || len(keys) != 1 {
			t.Fatal("expected a single public key record")
		}
		return keys[0]
	}
	k := list()
	if k.Used || k.Address != "240.1.0.20" {
		t.Fatal("incorrect reservation")
	}
	for _, field := range []string{k.ID, k.Name, k.Group, k.Address, "10.0.0.0/24", "8123", k.Expires.Format(time.RFC3339), key} {
		if !strings.Contains(create.out, field) {
			t.Fatal("missing public issuance details")
		}
	}
	args := []string{"join", srv.URL, path, "--role", "service", "--route", "10.0.0.0/25", "--key-file", key}
	// A collision on a host already running Liner must not spend the key.
	existing := filepath.Join(dir, "production.yaml")
	const original = "dialer:\n  net: local://\n"
	writeNetFile(t, existing, original)
	args[2] = existing
	runCtl(srv, 0, args...).check(t, 2, secret)
	if list().Used || string(must(os.ReadFile(existing))) != original {
		t.Fatal("existing configuration modified or key consumed")
	}
	args[2] = path
	out := runCtl(srv, 5*time.Second, args...)
	out.check(t, 0, secret)
	if strings.Contains(out.err, "waiting for approval") || !list().Used {
		t.Fatal("key was not consumed automatically")
	}
	cfg, err := NewConfig(path)
	if err != nil || len(cfg.Tunnel) != 1 || cfg.Tunnel[0].RemoteListen[0] != "exit.liner:8123" || cfg.Dialer["exitlocal"] != "" {
		t.Fatal("wrong exit configuration")
	}
	data := string(must(os.ReadFile(path)))
	if strings.Contains(data, secret) || !strings.Contains(data, "10.0.0.0/25") {
		t.Fatal("invalid device config")
	}
	runCtl(srv, 0, "join", "--refresh", srv.URL, path).check(t, 0, secret)
	if string(must(os.ReadFile(existing))) != original {
		t.Fatal("refresh changed another instance")
	}
	args[2] = filepath.Join(dir, "second.yaml")
	reuse := runCtl(srv, 5*time.Second, args...)
	if reuse.exit == 0 || strings.Contains(reuse.err+reuse.out, secret) {
		t.Fatal("unexpected key reuse result")
	}
	if _, err := os.Stat(args[2]); !os.IsNotExist(err) {
		t.Fatal("failed join left a file")
	}
}
