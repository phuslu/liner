package main

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const ctlTestKeyID = "k_7m2qx4tb"

func TestCtlKeyUsage(t *testing.T) {
	for _, topic := range []string{"key", "key create", "key revoke", "list keys", "join"} {
		o := runCtl(nil, 0, append([]string{"help"}, strings.Fields(topic)...)...)
		o.check(t, 0)
		if !strings.Contains(o.out, "liner ctl "+topic) || topic == "join" && !strings.Contains(o.out, "--key-file PATH|-") {
			t.Error("missing help for", topic)
		}
	}
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid arguments reached console")
		w.WriteHeader(500)
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	path := filepath.Join(dir, "nas.key")
	for _, flags := range [][]string{
		{"--role=access"}, {"--name=nas"}, {"--name=nas", "--role=service"},
		{"--name=nas", "--role=access", "--exit"}, {"--name=nas", "--role=access", "--port=22"},
		{"--name=nas", "--role=service", "--exit", "--port=3128"},
		{"--name=nas", "--role=service", "--port=22", "--exit-port=8123"},
		{"--name=nas", "--role=access", "--ttl="}, {"--name=nas", "--role=access", "--ttl=-1h"},
		{"--name=nas", "--role=access", "--ttl=0"}, {"--name=nas", "--role=access", "--ttl=1d"},
		{"--name=nas", "--role=access", "--allow=@"}, {"--name=nas", "--role=access", "--yes"},
	} {
		runCtl(srv, 0, append([]string{"key", "create", "--out", path}, flags...)...).check(t, 2)
	}
	key := "lj_" + strings.Repeat("a", 52)
	writeNetFile(t, path, key)
	for _, args := range [][]string{
		{"key", "create", "--name=nas", "--role=access"},
		{"key", "create", "--name=nas", "--role=access", "--out=-"},
		{"key", "revoke", key, "--json"}, {"key", "revoke", "k_ABCDEFGH", "--yes"},
		{"key", "revoke", "k_00000000", "--yes"}, {"list", "keys", "--group=home"},
		{"join", srv.URL, path + ".yaml", "--refresh", "--key-file", "-"},
		{"join", srv.URL, path + ".yaml", "--role=access", "--key-file", path, "--group=home"},
		{"join", srv.URL, path + ".yaml", "--role=access", "--key-file="},
	} {
		runCtl(srv, 0, args...).check(t, 2, key)
	}
	o := runCtl(srv, 0, "key", "revoke", ctlTestKeyID)
	o.check(t, 2)
	if !strings.Contains(o.err, "key revoke "+ctlTestKeyID+" --yes") {
		t.Error("missing confirmation hint")
	}
	for _, data := range []string{"", key[3:], strings.ToUpper(key), key[:54], key + "a", key + "\n\n", key + "\r\nextra", key + "\n" + key} {
		writeNetFile(t, path, data)
		runCtl(srv, 0, "join", srv.URL, path+".yaml", "--role=access", "--key-file", path).check(t, 2, key)
	}
}

func TestCtlKeyAdmin(t *testing.T) {
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	path := filepath.Join(dir, "gw.key")
	secret := "lj_" + strings.Repeat("a", 52)
	info := consoleKeyInfo{
		ID: ctlTestKeyID, Name: "gw", Group: "home", Address: "240.1.0.20",
		Roles: []string{"service", "access"}, Ports: []uint16{22, 80}, Allow: "@own|nas",
		// The client clock can be ahead of the issuer's clock.
		Routes: []string{"10.0.0.0/24"}, ExitNode: true, ExitPort: 8123, Expires: time.Now().Add(-time.Minute),
	}
	var creates atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if consoleBearer(r) != consoleAdminToken || r.Header.Get("X-Liner-Join-Key") != "" {
			t.Error("unexpected key management authentication")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /console/api/keys":
			creates.Add(1)
			var in consoleKeyRequest
			if decodeConsole(r.Body, &in) != nil || in.Name != info.Name || in.Group != info.Group || in.Address != info.Address ||
				!slices.Equal(in.Roles, info.Roles) || !slices.Equal(in.Ports, info.Ports) || !slices.Equal(in.Routes, info.Routes) ||
				!in.ExitNode || in.ExitPort != 8123 || in.Allow == nil || *in.Allow != info.Allow || in.TTL != "1h30m" {
				t.Error("incorrect key bindings")
			}
			json.NewEncoder(w).Encode(consoleResult[consoleKeyResult]{consoleKeyResult{info, secret}})
		case "GET /console/api/keys":
			public := info
			public.Revoked = true
			json.NewEncoder(w).Encode(consoleList[consoleKeyInfo]{Items: []consoleKeyInfo{public}})
		case "POST /console/api/keys/revoke":
			var in consoleDenyRequest
			if decodeConsole(r.Body, &in) != nil || in.ID != info.ID {
				t.Error("wrong key revocation")
			}
			json.NewEncoder(w).Encode(consoleResult[consoleDenyRequest]{in})
		default:
			t.Error("unexpected console request")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	args := []string{"--json", "key", "create", "--name=gw", "--group=home", "--address=240.1.0.20",
		"--role=service,access", "--port=80,22", "--allow=@own,nas", "--route=10.0.0.0/24", "--exit", "--exit-port=8123", "--ttl=1h30m", "--out", path}
	o := runCtl(srv, 0, args...)
	o.check(t, 0, secret)
	var public map[string]any
	if json.Unmarshal([]byte(o.out), &public) != nil || public["id"] != info.ID || public["file"] != path || public["expires"] == nil {
		t.Fatal("missing public key metadata")
	}
	if _, ok := public["key"]; ok {
		t.Error("key field in public output")
	}
	runCtl(srv, 0, args...).check(t, 2, secret)
	if creates.Load() != 1 || string(must(os.ReadFile(path))) != secret+"\n" {
		t.Fatal("existing key file was overwritten or a second key was issued")
	}
	if runtime.GOOS != "windows" && must(os.Stat(path)).Mode().Perm() != 0600 {
		t.Error("key file permissions")
	}
	o = runCtl(srv, 0, "key", "revoke", info.ID, "--yes", "-o", "json")
	o.check(t, 0, secret)
	if strings.TrimSpace(o.out) != `{"status":"revoked"}` {
		t.Error("incorrect revocation output")
	}
	o = runCtl(srv, 0, "list", "keys")
	o.check(t, 0, secret)
	for _, field := range []string{info.ID, info.Address, info.Allow, "10.0.0.0/24", "8123", "REVOKED", "USED", info.Expires.Format(time.RFC3339)} {
		if !strings.Contains(o.out, field) {
			t.Error("missing key table field", field)
		}
	}
}

func TestCtlKeyBadResponse(t *testing.T) {
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	path := filepath.Join(dir, "nas.key")
	secret := "lj_" + strings.Repeat("a", 52)
	info := consoleKeyInfo{ID: ctlTestKeyID, Name: "nas", Group: "default", Roles: []string{"access"}, Expires: time.Now().Add(time.Hour)}
	bodies := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/console/api/keys" && r.Method == "POST" {
			var in consoleKeyRequest
			if decodeConsole(r.Body, &in) != nil || in.TTL != "1h" || in.Allow == nil || *in.Allow != "" {
				t.Error("lost default TTL or explicit empty allow")
			}
		}
		select {
		case body := <-bodies:
			io.WriteString(w, body)
		default:
			t.Error("unexpected retry")
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	for _, change := range []func(*consoleKeyResult){
		func(k *consoleKeyResult) { k.Key = strings.ToUpper(secret) },
		func(k *consoleKeyResult) { k.Key = secret[:54] },
		func(k *consoleKeyResult) { k.ID = secret },
		func(k *consoleKeyResult) { k.Allow = "*" },
		func(k *consoleKeyResult) { k.Group = "other" },
		func(k *consoleKeyResult) { k.Used = true },
		func(k *consoleKeyResult) { k.Revoked = true },
		func(k *consoleKeyResult) { k.Expires = time.Time{} },
		func(k *consoleKeyResult) { k.Roles = []string{"service"}; k.Ports = []uint16{22} },
	} {
		k := consoleKeyResult{info, secret}
		change(&k)
		bodies <- string(must(json.Marshal(consoleResult[consoleKeyResult]{k})))
		o := runCtl(srv, 0, "key", "create", "--name=nas", "--role=access", "--allow=", "--out", path, "--json")
		o.check(t, 1, secret, k.Key)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal("bad response left key file")
		}
	}
	for _, body := range []string{`{}`, `{"items":null}`, `{"items":[{"id":"` + secret + `"}]}`,
		string(must(json.Marshal(consoleList[consoleKeyResult]{Items: []consoleKeyResult{{info, secret}}}))),
	} {
		bodies <- body
		runCtl(srv, 0, "list", "keys", "--json").check(t, 1, secret)
	}
	bodies <- `{"result":{"id":"k_aaaaaaaa"}}`
	runCtl(srv, 0, "key", "revoke", ctlTestKeyID, "--yes").check(t, 1, secret)
}

func TestCtlKeyCreateConflict(t *testing.T) {
	dir := t.TempDir()
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	secret := "lj_" + strings.Repeat("a", 52)
	path := filepath.Join(dir, "nas.key")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in consoleKeyRequest
		if decodeConsole(r.Body, &in) != nil || in.Allow != nil {
			t.Error("omitted allow became explicit")
		}
		w.WriteHeader(409)
		io.WriteString(w, secret)
	}))
	defer srv.Close()
	o := runCtl(srv, 0, "key", "create", "--name=nas", "--role=access", "--out", path, "--server", srv.URL, "--token-file", admin, "-o=json")
	o.check(t, 4, secret)
	if _, err := os.Stat(path); !os.IsNotExist(err) || !json.Valid([]byte(o.out)) {
		t.Fatal("failed creation left a file or invalid JSON")
	}
}

func TestCtlKeyStdin(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	secret := "lj_" + strings.Repeat("a", 52)
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.yaml")
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	pairing := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data := must(io.ReadAll(r.Body))
		if bytes.Contains(data, []byte(secret)) || strings.Contains(r.URL.String(), secret) {
			t.Error("join key outside dedicated header")
		}
		switch r.Method + " " + r.URL.Path {
		case "POST /console/api/join":
			var in consoleJoinRequest
			if r.Header.Get("X-Liner-Join-Key") != secret || r.Header.Get("Authorization") != "" ||
				decodeConsole(bytes.NewReader(data), &in) != nil || in.Name != "" || in.Group != "" || in.ExitPort != 0 ||
				!in.ExitNode || !slices.Equal(in.Ports, []uint16{3128}) || bytes.Contains(data, []byte("exit_port")) {
				t.Error("unexpected join credentials or declaration")
			}
			pairing <- in.PairingSHA256
			io.WriteString(w, `{"result":{"status":"approved","id":"`+id+`"}}`)
		case "GET /console/api/join/" + id:
			if r.Header.Get("X-Liner-Join-Key") != "" || consoleDigest(consoleBearer(r)) != <-pairing {
				t.Error("poll did not use only the pairing credential")
			}
			io.WriteString(w, `{"result":{"status":"approved","name":"gw","group":"default","address":"240.1.0.20","roles":["service"],"ports":[3128],"exit_node":true,"exit_port":8123,"groups":[{"name":"default","subnet":"240.1.0.0/16"}]}}`)
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	var stdout, stderr bytes.Buffer
	c := ctlRun{stdin: strings.NewReader(secret + "\r\n"), stdout: &stdout, stderr: &stderr, roots: x509.NewCertPool(), pollInterval: time.Hour, joinTimeout: 5 * time.Second}
	c.roots.AddCert(srv.Certificate())
	exit := c.run([]string{"join", srv.URL, path, "--role", "service", "--port=3128", "--exit", "--key-file", "-", "--json"})
	o := ctlOutput{exit, stdout.String(), stderr.String()}
	o.check(t, 0, secret)
	if o.err != "" || !json.Valid([]byte(o.out)) {
		t.Fatal("unexpected interactive join output")
	}
	data := string(must(os.ReadFile(path)))
	if strings.Contains(data, secret) || !strings.Contains(data, "exit_port=8123") || !strings.Contains(data, "exit.liner:8123") {
		t.Error("wrong key-based configuration")
	}
}

func TestCtlKeyJoinReject(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	const approved = `{"result":{"status":"approved","id":"` + id + `"}}`
	secret := "lj_" + strings.Repeat("a", 52)
	dir := t.TempDir()
	key := filepath.Join(dir, "gw.key")
	writeNetFile(t, key, secret)
	path := filepath.Join(dir, "gw.yaml")
	for _, tc := range []struct{ submit, poll string }{
		{`{"result":{"status":"pending","id":"` + id + `","code":"AAAAAAAA"}}`, ""},
		{`{"result":{"status":"approved","id":"` + id + `","code":"AAAAAAAA"}}`, ""},
		{`{"result":{"status":"approved","id":"` + id + `","name":"gw"}}`, ""},
		{`{"result":{"status":"approved","id":"` + secret + `"}}`, ""},
		{approved, `{"result":{"status":"approved","name":"gw","group":"default","address":"240.1.0.20","roles":["service"],"exit_node":true,"exit_port":8124,"groups":[{"name":"default","subnet":"240.1.0.0/16"}]}}`},
		{approved, `{"result":{"status":"approved","name":"` + secret + `"}}`},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "POST" {
				io.WriteString(w, tc.submit)
				return
			}
			if tc.poll == "" {
				t.Error("polled after invalid submission response")
			}
			io.WriteString(w, tc.poll)
		}))
		o := runCtl(srv, time.Second, "join", srv.URL, path, "--role=service", "--exit", "--exit-port=8123", "--key-file", key, "-o", "json")
		srv.Close()
		o.check(t, 1, secret)
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Error("failed join left output file")
		}
	}
}
