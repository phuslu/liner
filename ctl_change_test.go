package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestCtlChangeRefresh(t *testing.T) {
	const line = "role=service,access ports=22,80 routes=10.0.0.0/24 exit_node=true exit_port=8123 transport=http3"
	both := []string{"service", "access"}
	current := ConsoleGrant{Roles: both, Ports: []uint16{22, 80}, Routes: []string{"10.0.0.0/24"}, ExitNode: true, ExitPort: 8123}
	for _, tc := range []struct {
		name, before string
		args         []string
		grant        ConsoleGrant
		want         string
	}{
		{"read", line, nil, current, line},
		{"transport", line, []string{"--transport=https"}, current, strings.Replace(line, "http3", "https", 1)},
		{"remove service", line, []string{"--role=access"}, ConsoleGrant{Roles: []string{"access"}, ExitPort: 8123}, "role=access exit_port=8123 transport=http3"},
		{"clear all", line, []string{"--port=", "--route=", "--exit=false"}, ConsoleGrant{Roles: both, ExitPort: 8123}, "role=service,access exit_port=8123 transport=http3"},
		{"narrow", line, []string{"--port=22", "--exit=false"}, ConsoleGrant{Roles: both, Ports: []uint16{22}, Routes: current.Routes, ExitPort: 8123}, "role=service,access ports=22 routes=10.0.0.0/24 exit_port=8123 transport=http3"},
		{"same exit port", line, []string{"--exit-port=8123"}, current, line},
		{"recover", "role=service ports=22 transport=http3", []string{"--exit"}, ConsoleGrant{Roles: []string{"service"}, Ports: []uint16{22}, ExitNode: true, ExitPort: 8123}, "role=service ports=22 exit_node=true exit_port=8123 transport=http3"},
		{"complete", "", []string{"--role=service", "--port=80"}, ConsoleGrant{Roles: []string{"service"}, Ports: []uint16{80}, ExitPort: 8123}, "role=service ports=80 exit_port=8123 transport=http3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, _ := ctlToken()
			var calls atomic.Int32
			change := tc.name != "read" && tc.name != "transport"
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if user, password, ok := r.BasicAuth(); !ok || user != "gw.liner" || password != token || r.Header.Get("X-Liner-Join-Key") != "" {
					t.Error("expected only device Basic credentials")
				}
				switch calls.Add(1) {
				case 1:
					if r.Method != "GET" || r.URL.Path != "/console/api/self" {
						t.Error("refresh did not start with self")
					}
					json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{ctlRouteResult(current)})
				case 2:
					if !change || r.Method != "POST" || r.URL.Path != "/console/api/join" {
						t.Error("unexpected change submission")
					}
					body := must(io.ReadAll(r.Body))
					var fields map[string]json.RawMessage
					var in consoleJoinRequest
					if json.Unmarshal(body, &fields) != nil || json.Unmarshal(body, &in) != nil || in.Host != "gw" || len(in.PairingSHA256) != 66 || strings.Contains(string(body), token) {
						t.Error("invalid change request")
					}
					for _, k := range []string{"token_sha256", "name", "address", "group"} {
						if _, ok := fields[k]; ok {
							t.Errorf("unexpected %s", k)
						}
					}
					g := tc.grant
					if !slices.Equal(in.Roles, g.Roles) || !slices.Equal(in.Routes, g.Routes) || in.ExitNode != g.ExitNode || !slices.Equal(in.Ports, g.Ports) {
						t.Error("incorrect merged declaration")
					}
					if g.ExitNode || len(g.Routes) > 0 {
						if in.ExitPort != 8123 {
							t.Error("missing fixed exit port")
						}
					} else if _, ok := fields["exit_port"]; ok {
						t.Error("exit port sent without an exit")
					}
					json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{ctlRouteResult(g)})
				default:
					t.Error("unexpected poll")
					w.WriteHeader(500)
				}
			}))
			defer srv.Close()
			path := filepath.Join(t.TempDir(), "gw.yaml")
			config := "dialer:\n  net: http3://gw.liner:" + token + "@" + srv.Listener.Addr().String() + "\n"
			if tc.before != "" {
				config = "# liner-join: " + tc.before + "\n" + config
			}
			writeNetFile(t, path, config)
			out := runCtl(srv, time.Second, append([]string{"join", "--refresh", srv.URL, path}, tc.args...)...)
			out.check(t, 0, token)
			if calls.Load() != 1 && !change || calls.Load() != 2 && change || strings.Contains(out.err, "approve") {
				t.Fatal("wrong submission or approval flow")
			}
			data := string(must(os.ReadFile(path)))
			if !strings.HasPrefix(data, "# liner-join: "+tc.want+"\n") || !strings.Contains(data, "gw.liner:"+token+"@") ||
				strings.Contains(data, "exit.liner:8123") != (tc.grant.ExitNode || len(tc.grant.Routes) > 0) ||
				strings.Contains(data, "127.0.0.1:8087") != strings.Contains(tc.want, "access") {
				t.Fatal("incorrect refreshed declaration, identity or listeners")
			}
		})
	}
}

func TestCtlJoinMismatchedPoll(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	var polled atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "POST /console/api/join":
			json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{
				consoleJoinResult{Status: "pending", ID: id, Code: "AAAAAAAA"},
			})
		case "GET /console/api/join/" + id:
			polled.Store(true)
			result := ctlRouteResult(ConsoleGrant{Roles: []string{"access"}})
			result.ID = strings.Repeat("b", 26)
			json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{result})
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	path := filepath.Join(t.TempDir(), "gw.yaml")
	out := runCtl(srv, 5*time.Second, "join", srv.URL, path, "--role=access")
	out.check(t, 1)
	if !polled.Load() || !strings.Contains(out.err, ctlBadResponse().Message) {
		t.Fatal("expected a bad response from the approval poll")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("mismatched poll left a configuration")
	}
}

func TestCtlChangeApproval(t *testing.T) {
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, status := range []string{"approved", "partial", "reapply", "denied", "expired", "timeout", "wrong ID", "unexpected code"} {
		t.Run(status, func(t *testing.T) {
			token, _ := ctlToken()
			path := filepath.Join(t.TempDir(), "gw.yaml")
			declaration := "role=service ports=22,80"
			args := []string{"--role=service,access", "--route=10.0.0.0/24", "--exit"}
			if status == "reapply" {
				declaration = "role=service,access ports=22,80 routes=10.0.0.0/24 exit_node=true"
				args = []string{"--port=22,80"}
			}
			prefix := "# liner-join: " + declaration + " transport=http3\ndialer:\n  net: http3://gw.liner:" + token + "@"
			var digest, pair atomic.Value
			var polls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Liner-Join-Key") != "" {
					t.Error("join key sent during change")
				}
				result := ctlRouteResult(ConsoleGrant{Roles: []string{"service"}, Ports: []uint16{22}})
				switch r.Method + " " + r.URL.Path {
				case "GET /console/api/self":
				case "POST /console/api/join":
					var in consoleJoinRequest
					if json.NewDecoder(r.Body).Decode(&in) != nil || in.ExitPort != 3128 || !in.ExitNode || strings.Join(in.Routes, ",") != "10.0.0.0/24" ||
						ctlPortString(in.Ports) != "22,80" || strings.Join(in.Roles, ",") != "service,access" {
						t.Error("change lost original limits or new capabilities")
					}
					digest.Store(in.PairingSHA256)
					result = consoleJoinResult{Status: "pending", ID: id, Code: "AAAAAAAA"}
				case "GET /console/api/join/" + id:
					key := consoleBearer(r)
					pair.Store(key)
					if _, ok := netTokenDigest(key); !ok || key == token || fmt.Sprintf("0x%x", sha256.Sum256([]byte(key))) != digest.Load() {
						t.Error("incorrect poll credentials")
					}
					if string(must(os.ReadFile(path))) != prefix+r.Host+"\n" {
						t.Error("file changed before approval")
					}
					switch {
					case polls.Add(1) == 1 || status == "timeout":
						result = consoleJoinResult{Status: "pending"}
					case status == "approved" || status == "reapply":
						result.Routes, result.ExitPort = []string{"10.0.0.0/25"}, 3128
						result.Address = "240.1.0.3"
					case status == "partial":
						// No exit granted on the first request.
					case status == "wrong ID":
						result.ID = strings.Repeat("b", 26)
					case status == "unexpected code":
						result.Code = "BBBBBBBB"
					default:
						result = consoleJoinResult{Status: status}
					}
				default:
					t.Error("unexpected request")
					w.WriteHeader(404)
					return
				}
				json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{result})
			}))
			defer srv.Close()
			original := prefix + srv.Listener.Addr().String() + "\n"
			writeNetFile(t, path, original)
			before := must(os.Stat(path))
			timeout, exit := 5*time.Second, 0
			switch status {
			case "timeout":
				timeout, exit = time.Millisecond, 8
			case "denied", "expired":
				exit = 7
			case "wrong ID", "unexpected code":
				exit = 1
			}
			out := runCtl(srv, timeout, append([]string{"join", "--refresh", srv.URL, path, "--transport=https", "--json"}, args...)...)
			out.check(t, exit, token)
			if exit == 7 && (!strings.Contains(out.err, "change request "+status) || !strings.Contains(out.err, "join --refresh")) {
				t.Fatal("missing change retry hint")
			}
			if status != "timeout" {
				key, _ := pair.Load().(string)
				out.check(t, exit, key)
			}
			if !json.Valid([]byte(out.out)) || !strings.Contains(out.err, "approve "+id+" --name gw --role service,access") || !strings.Contains(out.err, "code: AAAAAAAA") {
				t.Fatal("invalid JSON or missing approval hint")
			}
			data := string(must(os.ReadFile(path)))
			if exit != 0 {
				if data != original || !os.SameFile(before, must(os.Stat(path))) {
					t.Fatal("unsuccessful change replaced the configuration")
				}
				return
			}
			line, body, _ := strings.Cut(data, "\n")
			if !strings.HasPrefix(line, "# liner-join: role=service,access ports=22,80 routes=10.0.0.0/24 exit_node=true ") || !strings.Contains(body, "https://gw.liner:"+token+"@") ||
				strings.Contains(body, ".liner:80") || strings.Contains(body, "exitlocal") || strings.Contains(body, "127.0.0.1:8087") {
				t.Fatal("lost declaration or generated unapproved capabilities")
			}
			if strings.Contains(line, "exit_port=3128") != (status != "partial") || strings.Contains(body, "10.0.0.0/25") != (status != "partial") {
				t.Fatal("incorrect exit port or route after partial approval")
			}
		})
	}
}

func TestCtlChangeRejected(t *testing.T) {
	const line = "# liner-join: role=service ports=22 routes=10.0.0.0/24 exit_port=8123 transport=http3\n"
	for _, tc := range []struct {
		name, declaration string
		args              []string
		bad               func(*consoleJoinResult)
	}{
		{"missing role", "", []string{"--port=22"}, nil},
		{"missing service capabilities", "", []string{"--role=service"}, nil},
		{"conflicting role", line, []string{"--role=access", "--port=80"}, nil},
		{"changed exit port", line, []string{"--exit-port=8124"}, nil},
		{"zero exit port", line, []string{"--exit-port=0"}, nil},
		{"reserved port", line, []string{"--route=", "--port=8123"}, nil},
		{"existing service port", "", []string{"--role=service", "--exit", "--exit-port=22"}, nil},
		{"invalid self", line, []string{"--port=22"}, nil},
		{"wrong self", line, []string{"--port=22"}, nil},
		{"wrong device", line, nil, func(j *consoleJoinResult) { j.Name = "other" }},
		{"extra role", line, nil, func(j *consoleJoinResult) { j.Roles = []string{"access", "service"} }},
		{"extra port", line, nil, func(j *consoleJoinResult) { j.Ports = []uint16{22, 80} }},
		{"wider route", line, nil, func(j *consoleJoinResult) { j.Routes = []string{"10.0.0.0/23"} }},
		{"full exit", line, nil, func(j *consoleJoinResult) { j.ExitNode = true }},
		{"different exit port", line, nil, func(j *consoleJoinResult) { j.ExitPort++ }},
		{"lost exit port", line, nil, func(j *consoleJoinResult) { j.Routes, j.ExitPort = nil, 0 }},
		{"unexpected ID", line, nil, func(j *consoleJoinResult) { j.ID = strings.Repeat("a", 26) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token, _ := ctlToken()
			var submitted atomic.Bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				j := ctlRouteResult(ConsoleGrant{Roles: []string{"service"}, Ports: []uint16{22}})
				if tc.declaration != "" {
					j.ExitPort, j.Routes = 8123, []string{"10.0.0.0/24"}
				}
				switch r.Method + " " + r.URL.Path {
				case "GET /console/api/self":
					switch tc.name {
					case "invalid self":
						j.Roles = []string{"access"}
					case "wrong self":
						j.Name = "other"
					}
				case "POST /console/api/join":
					submitted.Store(true)
					if tc.bad != nil {
						tc.bad(&j)
					}
				default:
					t.Error("unexpected request")
					w.WriteHeader(500)
					return
				}
				json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{j})
			}))
			defer srv.Close()
			path := filepath.Join(t.TempDir(), "gw.yaml")
			original := tc.declaration + "dialer:\n  net: http3://gw.liner:" + token + "@" + srv.Listener.Addr().String() + "\n"
			writeNetFile(t, path, original)
			args, exit := tc.args, 2
			if tc.name == "invalid self" || tc.name == "wrong self" {
				exit = 1
			}
			if tc.bad != nil {
				args, exit = []string{"--port=22"}, 1
			}
			out := runCtl(srv, time.Second, append([]string{"join", "--refresh", srv.URL, path}, args...)...)
			out.check(t, exit, token)
			if submitted.Load() != (tc.bad != nil) || string(must(os.ReadFile(path))) != original {
				t.Fatal("invalid declaration submitted or invalid approval saved")
			}
		})
	}
}

func TestCtlChangePending(t *testing.T) {
	admin := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/console/api/pending" || consoleBearer(r) != consoleAdminToken {
			t.Error("invalid pending request")
		}
		io.WriteString(w, `{"items":[{"type":"join","id":"first"},{"type":"change","id":"second","name":"gw","address":"240.1.0.2","ports":[80],"current":{"name":"gw","address":"240.1.0.2","group":"home","roles":["service","access"],"ports":[22],"allow":"@own","routes":["10.0.0.0/24"],"exit_node":true,"exit_port":8123,"exit":"other"}}]}`)
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	out := runCtl(srv, 0, "list", "pending")
	out.check(t, 0)
	table := strings.Join(strings.Fields(out.out), " ")
	for _, want := range []string{"ID TYPE", "CURRENT", "first join", "second change", "gw 240.1.0.2 80", "group=home roles=service,access ports=22 allow=@own routes=10.0.0.0/24 exit_node=true exit_port=8123 exit=other"} {
		if !strings.Contains(table, want) {
			t.Errorf("pending table missing %q", want)
		}
	}
	out = runCtl(srv, 0, "list", "pending", "--json")
	out.check(t, 0)
	var items []consolePending
	if json.Unmarshal([]byte(out.out), &items) != nil || len(items) != 2 || items[0].Type != "join" || items[0].Current != nil ||
		items[1].Type != "change" || items[1].Current == nil || items[1].Current.ExitPort != 8123 || strings.Count(out.out, `"current"`) != 1 {
		t.Fatal("incorrect pending JSON")
	}
}
