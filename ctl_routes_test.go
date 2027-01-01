package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCtlRouteUsage(t *testing.T) {
	for cmd, want := range map[string][]string{
		"join":    {"--route", "--exit[=false]", "--exit-port", "3128", "join --refresh https://net.example.com nas.yaml --port 22,8080"},
		"approve": {"--route", "--exit[=false]"},
		"set":     {"--route", "--exit-node=false", "--exit DEVICE|none"},
		"list":    {"list routes"},
	} {
		o := runCtl(nil, 0, cmd, "--help")
		o.check(t, 0)
		for _, s := range want {
			if !strings.Contains(o.out, s) {
				t.Errorf("%s help missing %s", cmd, s)
			}
		}
	}
	for _, opt := range []string{"--route=", "--route=10.0.0.0/24", "--exit-node=false"} {
		o := runCtl(nil, 0, "set", "gw", opt)
		o.check(t, 2)
		if !strings.Contains(o.err, "liner ctl set gw "+opt+" --yes") {
			t.Error("missing confirmation command", opt)
		}
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("invalid arguments reached console")
		w.WriteHeader(500)
	}))
	defer srv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "gw.yaml")
	admin := filepath.Join(dir, "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_SERVER", srv.URL)
	t.Setenv("LINER_TOKEN_FILE", admin)
	for _, args := range [][]string{
		{"join", srv.URL, path, "--role", "access", "--exit"},
		{"join", srv.URL, path, "--role", "access", "--exit=false"},
		{"join", srv.URL, path, "--role", "access", "--route=10.0.0.0/24"},
		{"join", srv.URL, path, "--role", "service", "--port=22", "--exit-port=8080"},
		{"join", srv.URL, path, "--role", "service", "--exit", "--port=3128"},
		{"join", srv.URL, path, "--role", "service", "--exit", "--port=22", "--exit-port=22"},
		{"join", srv.URL, path, "--role", "service", "--exit", "--exit-port=0"},
		{"join", srv.URL, path, "--role", "service", "--exit", "--exit-port=65536"},
		{"join", srv.URL, path, "--role", "service", "--exit", "--port=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32"},
		{"join", srv.URL, path, "--role", "service", "--exit", "--route="},
		{"join", srv.URL, path, "--role", "service", "--route=10.0.0.0/24|10.0.1.0/24"},
		{"join", srv.URL, path, "--role", "service", "--route=10.0.0.0/24,10.0.0.0/25"},
		{"approve", "id", "--name=gw", "--role=access", "--exit"},
		{"approve", "id", "--name=gw", "--role=service", "--exit=invalid"},
		{"approve", "id", "--name=gw", "--role=service", "--exit-port=8080"},
		{"set", "gw", "--route=10.0.0.1/24", "--yes"},
		{"set", "gw", "--exit-node", "--yes"},
		{"set", "gw", "--exit-node=true", "--yes"},
		{"set", "gw", "--exit=none", "--yes"},
		{"set", "gw", "--exit="},
		{"set", "gw", "--exit=exit"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) { runCtl(srv, 0, args...).check(t, 2) })
	}
	for _, opt := range []string{"--route=10.0.0.1/24", "--exit=true", "--exit=invalid", "--role="} {
		runCtl(srv, 0, "join", "--refresh", srv.URL, path, opt).check(t, 2)
	}
}

func TestCtlRouteAdmin(t *testing.T) {
	admin := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	bodies := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if consoleBearer(r) != consoleAdminToken {
			t.Error("missing admin credentials")
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /console/api/routes":
			io.WriteString(w, `{"items":[{"name":"gw","routes":["10.0.0.0/24","10.0.1.0/24"],"exit_node":true,"exit_port":3128,"online":false}]}`)
		case "POST /console/api/approve", "POST /console/api/set":
			bodies <- string(must(io.ReadAll(r.Body)))
			io.WriteString(w, `{"result":{"name":"gw","status":"approved"}}`)
		default:
			t.Error("unexpected console request")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	o := runCtl(srv, 0, "list", "routes")
	o.check(t, 0)
	if strings.Join(strings.Fields(o.out), " ") != "NAME ROUTES EXIT_NODE EXIT_PORT ONLINE gw 10.0.0.0/24,10.0.1.0/24 true 3128 false" {
		t.Error("unexpected routes table", o.out)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"approve", "id", "--role", "service", "--name", "gw", "--exit", "--route", "10.0.0.0/25"}, `{"id":"id","name":"gw","roles":["service"],"routes":["10.0.0.0/25"],"exit_node":true}`},
		{[]string{"approve", "id", "--role", "service", "--name", "gw", "--exit=false", "--route="}, `{"id":"id","name":"gw","roles":["service"],"routes":[],"exit_node":false}`},
		{[]string{"set", "gw", "--route", "", "--exit-node=false", "--yes"}, `{"name":"gw","routes":[],"exit_node":false}`},
		{[]string{"set", "gw", "--route=::ffff:10.0.0.0/120,10.0.1.0/24", "--yes"}, `{"name":"gw","routes":["10.0.0.0/24","10.0.1.0/24"]}`},
		{[]string{"set", "pc", "--exit", "gw"}, `{"name":"pc","exit":"gw"}`},
		{[]string{"set", "pc", "--exit=none"}, `{"name":"pc","exit":"none"}`},
	} {
		runCtl(srv, 0, tc.args...).check(t, 0)
		var got, want map[string]any
		if json.Unmarshal([]byte(<-bodies), &got) != nil || json.Unmarshal([]byte(tc.want), &want) != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("incorrect patch for %v", tc.args)
		}
	}
}

func TestCtlRouteDeclaration(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /console/api/join":
			var in consoleJoinRequest
			if json.NewDecoder(r.Body).Decode(&in) != nil || in.ExitPort != 3128 || !in.ExitNode || strings.Join(in.Routes, ",") != "10.0.0.0/24" {
				t.Error("missing exit declaration")
			}
			io.WriteString(w, `{"result":{"status":"pending","id":"`+id+`","code":"AAAAAAAA"}}`)
		case "GET /console/api/join/" + id:
			io.WriteString(w, `{"result":{"status":"approved","name":"gw","roles":["service"],"address":"240.1.0.10","group":"default","groups":[{"name":"default","subnet":"240.1.0.0/16"}]}}`)
		case "GET /console/api/self":
			if user, _, ok := r.BasicAuth(); !ok || user != "gw.liner" {
				t.Error("missing device credentials")
			}
			io.WriteString(w, `{"result":{"status":"approved","name":"gw","roles":["service"],"address":"240.1.0.10","group":"default","groups":[{"name":"default","subnet":"240.1.0.0/16"}],"routes":["10.0.0.0/24"],"exit_node":true,"exit_port":8123}}`)
		default:
			t.Error("unexpected console request")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "gw.yaml")
	read := func() string { return string(must(os.ReadFile(path))) }
	o := runCtl(srv, 5*time.Second, "join", srv.URL, path, "--role", "service", "--name", "gw", "--route", "10.0.0.0/24", "--exit")
	o.check(t, 0)
	line, body, _ := strings.Cut(read(), "\n")
	if !strings.Contains(o.err, "--route 10.0.0.0/24 --exit") || !strings.Contains(line, "routes=10.0.0.0/24") || !strings.Contains(line, "exit_node=true") || strings.Contains(line, "exit_port=") {
		t.Fatal("missing approval hint or original exit declaration")
	}
	if strings.Contains(body, "exit.liner:") || strings.Contains(body, "http:") || strings.Contains(body, "exitlocal") {
		t.Fatal("unapproved exit was generated")
	}
	refresh := []string{"join", "--refresh", srv.URL, path}
	runCtl(srv, 0, refresh...).check(t, 0)
	if read() != line+"\n"+body {
		t.Fatal("refresh assigned an exit port outside the declaration")
	}
	for _, bad := range []string{"routes=10.0.0.1/24", "routes=10.0.0.0/24|10.0.1.0/24", "exit_node=yes", "exit_port=0", "exit_port=65536", "ports=3128 exit_node=true exit_port=3128", "exit_node=true exit_node=false"} {
		data := "# liner-join: role=service " + bad + "\n" + body
		writeNetFile(t, path, data)
		runCtl(srv, 0, refresh...).check(t, 2)
		if read() != data {
			t.Fatal("invalid declaration overwritten")
		}
	}
	legacy := "# liner-join: role=service ports=22 transport=http3\n" + body
	writeNetFile(t, path, legacy)
	runCtl(srv, 0, refresh...).check(t, 0)
	if read() != legacy {
		t.Fatal("refresh changed legacy configuration")
	}
	writeNetFile(t, path, body)
	runCtl(srv, 0, refresh...).check(t, 0)
	line, body, _ = strings.Cut(read(), "\n")
	if !strings.Contains(line, "routes=10.0.0.0/24") || !strings.Contains(line, "exit_node=true") || !strings.Contains(line, "exit_port=8123") || !strings.Contains(body, "exit.liner:8123") {
		t.Fatal("missing declaration not restored from self")
	}
}

func TestCtlListLearned(t *testing.T) {
	admin := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	const exits = `[{"name":"gw","routes":[],"exit_node":true,"exit_port":3128,"online":false}]`
	const learned = `[{"name":"app","next_hop":"branch","hops":2,"path":["leaf.example","branch.example"]}]`
	const conflicts = `[{"name":"db","next_hop":"branch","owner":"local"}]`
	for _, tc := range []struct{ fields, json, table string }{
		{"", `{"learned":[],"conflicts":[]}`, "NAME NEXT_HOP HOPS PATH"},
		{`,"learned":` + learned, `{"learned":` + learned + `,"conflicts":[]}`, "NAME NEXT_HOP HOPS PATH app branch 2 leaf.example,branch.example"},
		{`,"learned":` + learned + `,"conflicts":` + conflicts, `{"learned":` + learned + `,"conflicts":` + conflicts + `}`,
			"NAME NEXT_HOP HOPS PATH app branch 2 leaf.example,branch.example CONFLICTS NAME NEXT_HOP OWNER db branch local"},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.Path != "/console/api/routes" || consoleBearer(r) != consoleAdminToken {
				t.Error("unexpected console request")
			}
			io.WriteString(w, `{"items":`+exits+tc.fields+`}`)
		}))
		defer srv.Close()
		t.Setenv("LINER_SERVER", srv.URL)
		for _, name := range []string{"routes", "learned"} {
			wantJSON, wantTable := tc.json, tc.table
			if name == "routes" {
				wantJSON, wantTable = exits, "NAME ROUTES EXIT_NODE EXIT_PORT ONLINE gw true 3128 false"
			}
			o := runCtl(srv, 0, "list", name)
			o.check(t, 0)
			if strings.Join(strings.Fields(o.out), " ") != wantTable {
				t.Fatal(o.out)
			}
			o = runCtl(srv, 0, "list", name, "-o", "json")
			o.check(t, 0)
			if strings.TrimSpace(o.out) != wantJSON {
				t.Fatal(o.out)
			}
		}
	}
}
