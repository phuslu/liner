package main

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"text/template"

	"github.com/goccy/go-yaml"
	"github.com/puzpuzpuz/xsync/v4"
)

func TestCtlRouteApproval(t *testing.T) {
	d := ctlDeclaration{roles: []string{"service"}, routes: []string{"10.0.0.0/25", "10.0.0.128/25"}}
	g := ConsoleGrant{Name: "gw", Roles: d.roles, ExitPort: 3128}
	for _, route := range []string{"10.0.0.64/26", "10.0.0.0/24"} {
		g.Routes = []string{route}
		if !d.accepts("gw", &g) {
			t.Errorf("rejected subset %s", route)
		}
	}
	for _, route := range []string{"10.0.0.0/23", "10.0.1.0/24", "10.0.0.0/25|10.0.0.128/25"} {
		g.Routes = []string{route}
		if d.accepts("gw", &g) {
			t.Errorf("accepted invalid approval %s", route)
		}
	}
	g.Routes, g.ExitNode = nil, true
	if d.accepts("gw", &g) {
		t.Fatal("accepted undeclared full exit")
	}
	d.exitNode = true
	if !d.accepts("gw", &g) {
		t.Fatal("rejected full exit alone")
	}
	g.ExitPort++
	if d.accepts("gw", &g) {
		t.Fatal("accepted changed exit port")
	}
}

func ctlRouteResult(g ConsoleGrant, available ...string) consoleJoinResult {
	g.Name, g.Group, g.Address = "gw", "default", "240.1.0.2"
	return consoleJoinResult{
		Status: "approved", ConsoleGrant: &g, AvailableRoutes: available,
		Groups: []consoleSubnet{{Name: "default", Subnet: "240.1.0.0/16"}},
	}
}

func ctlRouteConfig(t *testing.T, d ctlDeclaration, j consoleJoinResult) (Config, string) {
	t.Helper()
	data, e := d.config("net.example.com:443", "test", j, emptyCtlSubnets)
	if e != nil {
		t.Fatal(e)
	}
	var cfg Config
	if err := yaml.Unmarshal([]byte(data), &cfg); err != nil {
		t.Fatal(err)
	}
	for _, tunnel := range cfg.Tunnel {
		h := TunnelHandler{Config: tunnel, Dialers: cfg.Dialer}
		if err := h.Load(); err != nil || h.netPort == 0 || tunnel.Dialer != "net" {
			t.Fatalf("invalid mesh tunnel: %v", err)
		}
	}
	line, _, _ := strings.Cut(data, "\n")
	return cfg, line
}

func ctlRouteForward(t *testing.T, cfg HTTPConfig) *HTTPForwardHandler {
	t.Helper()
	f := &Functions{RegexpCache: xsync.NewMap[string, *regexp.Regexp]()}
	if err := f.Load(); err != nil {
		t.Fatal(err)
	}
	h := &HTTPForwardHandler{Config: cfg, Functions: f}
	if err := h.Load(t.Context()); err != nil {
		t.Fatal(err)
	}
	return h
}

func checkCtlRoute(t *testing.T, h *HTTPForwardHandler, method, host, policy, dialer string) {
	t.Helper()
	eval := func(tpl *template.Template, value string) string {
		if tpl == nil {
			return value
		}
		var b strings.Builder
		if err := tpl.Execute(&b, map[string]any{"Request": &http.Request{Method: method, Host: host}}); err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(b.String())
	}
	if got := eval(h.policy, h.Config.Forward.Policy); got != policy {
		t.Errorf("%s %s policy = %q, want %q", method, host, got, policy)
	}
	if policy == "bypass_auth" {
		if got := eval(h.dialer, h.Config.Forward.Dialer); got != dialer {
			t.Errorf("%s %s dialer = %q, want %q", method, host, got, dialer)
		}
	}
}

func TestCtlRouteExitConfig(t *testing.T) {
	d := ctlDeclaration{roles: []string{"service"}, transport: "https", routes: []string{"10.0.0.0/24", "10.0.2.0/25"}, exitPort: 3128}
	g := ConsoleGrant{Roles: d.roles, Routes: []string{"10.0.0.128/25", "10.0.2.0/24", "10.0.3.0/24"}, ExitNode: true}
	cfg, line := ctlRouteConfig(t, d, ctlRouteResult(g))
	if !strings.Contains(line, "routes=10.0.0.0/24,10.0.2.0/25") || !strings.Contains(line, "exit_port=3128") || strings.Contains(line, "exit_node") {
		t.Fatalf("changed declaration: %s", line)
	}
	if len(cfg.Http) != 1 || cfg.Http[0].Listen[0] != "240.0.0.1:3128" || len(cfg.Tunnel) != 1 ||
		cfg.Tunnel[0].RemoteListen[0] != "exit.liner:3128" || cfg.Tunnel[0].ProxyPass != cfg.Http[0].Listen[0] || cfg.Dialer["exitlocal"] != "" {
		t.Fatal("incorrect route-only exit")
	}
	h := ctlRouteForward(t, cfg.Http[0])
	checkCtlRoute(t, h, "CONNECT", "10.0.0.128:22", "bypass_auth", "local")
	checkCtlRoute(t, h, "CONNECT", "10.0.2.127:5432", "bypass_auth", "local")
	checkCtlRoute(t, h, "GET", "10.0.0.128:80", "reject", "")
	other := []string{"10.0.0.127:22", "10.0.2.128:22", "10.0.3.1:22", "010.0.0.128:22", "10.0.0.128.:22", "example.com:443", "[::1]:443", "169.254.169.254:80"}
	for _, host := range other {
		checkCtlRoute(t, h, "CONNECT", host, "reject", "")
	}

	d.exitNode = true
	cfg, line = ctlRouteConfig(t, d, ctlRouteResult(g))
	if !strings.Contains(line, "exit_node=true") || cfg.Dialer["exitlocal"] != "local://?public_only=true" {
		t.Fatal("missing public-only full exit")
	}
	h = ctlRouteForward(t, cfg.Http[0])
	checkCtlRoute(t, h, "GET", "example.com:80", "reject", "")
	checkCtlRoute(t, h, "CONNECT", "10.0.0.128:22", "bypass_auth", "local")
	for _, host := range other {
		checkCtlRoute(t, h, "CONNECT", host, "bypass_auth", "exitlocal")
	}
	g.Routes = nil
	cfg, _ = ctlRouteConfig(t, d, ctlRouteResult(g))
	h = ctlRouteForward(t, cfg.Http[0])
	checkCtlRoute(t, h, "CONNECT", "10.0.0.128:22", "bypass_auth", "exitlocal")
	checkCtlRoute(t, h, "GET", "example.com:80", "reject", "")
}

func TestCtlRouteOnlyRevocation(t *testing.T) {
	d := ctlDeclaration{roles: []string{"service"}, transport: "http3", routes: []string{"10.0.0.0/24"}, exitPort: 3128}
	g := ConsoleGrant{Name: "gw", Roles: d.roles, Routes: []string{"10.0.0.0/25"}, ExitPort: 3128}
	cfg, line := ctlRouteConfig(t, d, ctlRouteResult(g))
	if len(cfg.Http) != 1 {
		t.Fatal("missing route-only listener")
	}
	h := ctlRouteForward(t, cfg.Http[0])
	checkCtlRoute(t, h, "CONNECT", "10.0.0.5:5432", "bypass_auth", "local")
	checkCtlRoute(t, h, "CONNECT", "10.0.0.128:5432", "reject", "")

	g.Routes = nil
	for _, port := range []uint16{3128, 0} {
		g.ExitPort = port
		if !d.accepts("gw", &g) {
			t.Fatal("rejected approval with all routes withdrawn")
		}
		cfg, refreshed := ctlRouteConfig(t, d, ctlRouteResult(g))
		if refreshed != line || len(cfg.Http) != 0 || len(cfg.Tunnel) != 0 || cfg.Dialer["exitlocal"] != "" {
			t.Errorf("withdrawn exit with port %d changed declaration or stayed active", port)
		}
	}
}

func TestCtlRouteDualRoleAndPAC(t *testing.T) {
	d := ctlDeclaration{roles: []string{"service", "access"}, transport: "http3", ports: []uint16{22}, exitNode: true, exitPort: 4128}
	g := ConsoleGrant{Roles: d.roles, Ports: d.ports, ExitNode: true, ExitPort: 4128}
	var available []string
	for i := range 17 {
		available = append(available, fmt.Sprintf("10.0.%d.128/25", i))
	}
	cfg, line := ctlRouteConfig(t, d, ctlRouteResult(g, available...))
	if len(cfg.Tunnel) != 2 || cfg.Tunnel[0].RemoteListen[0] != ".liner:22" || cfg.Tunnel[1].RemoteListen[0] != "exit.liner:4128" ||
		len(cfg.Http) != 2 || cfg.Http[0].Listen[0] != "240.0.0.1:4128" || cfg.Tunnel[1].ProxyPass != cfg.Http[0].Listen[0] || cfg.Http[1].Listen[0] != "127.0.0.1:8087" {
		t.Fatal("service, exit and access must coexist")
	}
	pac := func(h *HTTPForwardHandler) string {
		web := h.Config.Web[0]
		index := HTTPWebIndexHandler{Location: web.Location, Headers: web.Index.Headers, Body: web.Index.Body, Functions: h.Functions}
		if err := index.Load(t.Context()); err != nil || index.Location != "/proxy.pac" {
			t.Fatalf("invalid PAC: %v", err)
		}
		var b strings.Builder
		if err := index.body.Execute(&b, nil); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	h := ctlRouteForward(t, cfg.Http[1])
	for _, host := range []string{"nas.liner:22", "240.1.0.2:80", "10.0.16.128:5432"} {
		checkCtlRoute(t, h, "CONNECT", host, "bypass_auth", "net")
	}
	checkCtlRoute(t, h, "CONNECT", "10.0.16.127:22", "reject", "")
	checkCtlRoute(t, h, "GET", "example.com", "reject", "")
	if body := pac(h); !strings.Contains(body, `isInNet(host, "10.0.16.128", "255.255.255.128")`) || !strings.Contains(body, `return "DIRECT"`) {
		t.Fatal("missing route or direct fallback in PAC")
	}

	g.ExitNode, g.Exit = false, "other"
	cfg, refreshed := ctlRouteConfig(t, d, ctlRouteResult(g, available...))
	if refreshed != line || len(cfg.Tunnel) != 1 || cfg.Tunnel[0].RemoteListen[0] != ".liner:22" || len(cfg.Http) != 1 || cfg.Dialer["exitlocal"] != "" {
		t.Fatal("revoked exit must leave only the declaration, ordinary service and access")
	}
	h = ctlRouteForward(t, cfg.Http[0])
	checkCtlRoute(t, h, "GET", "example.com", "bypass_auth", "net")
	if body := pac(h); !strings.Contains(body, `return "PROXY 127.0.0.1:8087"`) || strings.Contains(body, "DIRECT") || strings.Contains(body, "if (") {
		t.Fatal("selected exit must proxy every PAC target")
	}
}

func TestCtlRouteConfigLimits(t *testing.T) {
	d := ctlDeclaration{roles: []string{"service", "access"}, transport: "http3", ports: []uint16{22}}
	g := ConsoleGrant{Roles: d.roles, Ports: d.ports, Routes: []string{"10.0.0.0/24"}, ExitNode: true, ExitPort: 4128}
	for _, port := range []uint16{0, 3128} {
		if port != 0 {
			d.exitNode, d.exitPort = true, port
		}
		cfg, _ := ctlRouteConfig(t, d, ctlRouteResult(g))
		if len(cfg.Http) != 1 || len(cfg.Tunnel) != 1 || cfg.Dialer["exitlocal"] != "" {
			t.Fatal("refresh enabled an undeclared exit or port")
		}
	}
	for _, bad := range []string{`10.0.0.0/24") -}}local{{- if (true`, "10.0.0.0/24|10.0.1.0/24", "10.0.0.1/24", "127.0.0.0/8"} {
		for _, field := range []string{"declaration", "routes", "available", "exit"} {
			decl, j := d, ctlRouteResult(g)
			switch field {
			case "declaration":
				decl.routes = []string{bad}
			case "routes":
				j.Routes = []string{bad}
			case "available":
				j.AvailableRoutes = []string{bad}
			case "exit":
				j.Exit = bad
			}
			if data, e := decl.config("net.example.com:443", "test", j, emptyCtlSubnets); e == nil || data != "" {
				t.Errorf("accepted malformed %s", field)
			}
		}
	}
}
