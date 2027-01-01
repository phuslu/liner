package main

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func consoleRouteJoin(t *testing.T, h *HTTPWebConsoleHandler, fields string, status int) string {
	t.Helper()
	body := fmt.Sprintf(`{"host":"client","token_sha256":%q,"pairing_sha256":%q,%s}`, consoleDigest(netTestToken), consoleDigest(consolePair), fields)
	b := consoleCheck(t, h, consoleRequest("join", body, ""), status)
	if status != 200 {
		return ""
	}
	return consoleDecode(t, b).ID
}

func TestConsoleRouteDeclaration(t *testing.T) {
	h := testConsole(t, nil)
	for _, fields := range []string{
		`"roles":["service"]`,
		`"roles":["service","access"],"ports":[],"routes":[]`,
		`"roles":["access"],"exit_node":true`,
		`"roles":["access"],"routes":["10.0.0.0/24"]`,
		`"roles":["service"],"ports":[22],"exit_port":3128`,
		`"roles":["service"],"ports":[3128],"routes":["10.0.0.0/24"]`,
		`"roles":["service"],"ports":[80],"exit_node":true,"exit_port":80`,
		`"roles":["service"],"exit_node":true,"ports":[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32]`,
	} {
		consoleRouteJoin(t, h, fields, 400)
	}
	for _, routes := range [][]string{
		{""}, {"10.0.0.1/24"}, {"10.0.0.0/24|10.0.1.0/24"}, {"::1/128"}, {"240.0.0.0/8"},
		{"10.0.0.128/25", "10.0.0.0/24"}, {"::ffff:10.0.0.0/120", "10.0.0.0/24"},
	} {
		if _, ok := consoleRoutes(routes); ok {
			t.Fatal("accepted routes", routes)
		}
	}
	var routes []string
	for i := range 17 {
		routes = append(routes, fmt.Sprintf("10.0.%d.0/24", i))
	}
	if _, ok := consoleRoutes(routes[:16]); !ok {
		t.Fatal("rejected 16 routes")
	}
	if _, ok := consoleRoutes(routes); ok {
		t.Fatal("accepted 17 routes")
	}
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["10.0.0.128/25","::ffff:10.0.0.0/121"]`, 200)
	var pending consoleList[consolePending]
	b := consoleAPI(t, h, "pending", "", 200)
	if err := json.Unmarshal([]byte(b), &pending); err != nil || len(pending.Items) != 1 || pending.Items[0].ExitPort != 3128 ||
		!slices.Equal(pending.Items[0].Routes, []string{"10.0.0.0/25", "10.0.0.128/25"}) {
		t.Fatal(b)
	}
	approve := func(fields string, status int) string {
		t.Helper()
		return consoleAPI(t, h, "approve", fmt.Sprintf(`{"id":%q,"name":"gw","roles":["service"],%s}`, id, fields), status)
	}
	for _, patch := range []string{`"exit_node":true`, `"exit_port":8080`, `"exit_port":0`, `"routes":["10.0.0.0/23"]`, `"routes":["10.0.0.0/24","10.0.0.0/25"]`} {
		approve(patch, 400)
	}
	j := consoleDecode(t, approve(`"routes":["10.0.0.0/24"],"exit_port":3128`, 200))
	if j.ExitPort != 3128 || j.ExitNode || !slices.Equal(j.Routes, []string{"10.0.0.0/24"}) || len(j.AvailableRoutes) != 0 {
		t.Fatal("bad merged approval", j.ConsoleGrant)
	}
	old := h.State.snapshot.Load()
	for _, patch := range []string{`"exit_node":true`, `"exit_port":3128`, `"exit":"gw"`, `"routes":["10.0.0.0/23"]`, `"routes":["10.0.0.0/25|10.0.0.128/25"]`} {
		consoleAPI(t, h, "set", `{"name":"gw","group":"home",`+patch+`}`, 400)
	}
	if h.State.snapshot.Load() != old {
		t.Fatal("invalid patch changed snapshot")
	}
	consoleAPI(t, h, "set", `{"name":"gw","routes":["10.0.0.128/25"]}`, 200)
	consoleAPI(t, h, "set", `{"name":"gw","routes":["10.0.0.0/24"]}`, 400)

	id = consoleRouteJoin(t, h, `"roles":["service"],"routes":["10.0.0.0/24"]`, 200)
	body := consoleApproval(id, "other")
	consoleAPI(t, h, "approve", body, 409)
	consoleAPI(t, h, "approve", strings.Replace(body, "{", `{"routes":["10.0.0.192/26"],`, 1), 409)
	consoleAPI(t, h, "approve", strings.Replace(body, "{", `{"routes":["10.0.0.0/25"],`, 1), 200)
}

func TestConsoleRouteEmptyApproval(t *testing.T) {
	h := testConsole(t, nil)
	for i, roles := range []string{"service", "access"} {
		id := consoleRouteJoin(t, h, `"roles":["service","access"],"exit_node":true,"routes":["10.0.0.0/24"],"exit_port":8888`, 200)
		body := fmt.Sprintf(`{"id":%q,"name":"gw%d","roles":[%q]}`, id, i, roles)
		if roles == "service" {
			body = strings.Replace(body, "{", `{"routes":[],"exit_node":false,`, 1)
		} else {
			consoleAPI(t, h, "approve", strings.Replace(body, "{", `{"exit_node":true,`, 1), 400)
			consoleAPI(t, h, "approve", strings.Replace(body, "{", `{"routes":["10.0.0.0/24"],`, 1), 400)
		}
		raw := consoleAPI(t, h, "approve", body, 200)
		if roles == "service" && strings.Contains(raw, `"available_routes"`) {
			t.Fatal("service-only approval includes available_routes")
		}
		j := consoleDecode(t, raw)
		if j.ExitNode || j.Routes == nil || len(j.Routes) != 0 || len(j.Ports) != 0 || !slices.Equal(j.Roles, []string{roles}) {
			t.Fatal("bad empty approval", j.ConsoleGrant)
		}
	}
	if b := consoleAPI(t, h, "routes", "", 200); !strings.Contains(b, `"items":[]`) {
		t.Fatal(b)
	}
}

func TestConsoleRouteAccessAndCascade(t *testing.T) {
	cfg := newNetConfig(t)
	h := testConsole(t, cfg)
	consoleCheck(t, h, consoleRequest("routes", "", ""), 401)
	consoleAPI(t, h, "routes", "{}", 404)
	list := func() []consoleRoute {
		t.Helper()
		var out consoleList[consoleRoute]
		if err := json.Unmarshal([]byte(consoleAPI(t, h, "routes", "", 200)), &out); err != nil {
			t.Fatal(err)
		}
		return out.Items
	}
	id := consoleRouteJoin(t, h, `"roles":["service"],"ports":[3128],"routes":["10.0.0.0/24"],"exit_node":true,"exit_port":8888`, 200)
	body := fmt.Sprintf(`{"id":%q,"name":"gw","group":"home","roles":["service"],"routes":["10.0.0.0/25"],"exit_node":true,"exit_port":8888}`, id)
	consoleAPI(t, h, "approve", body, 200)
	id = consoleRouteJoin(t, h, `"roles":["service"],"routes":["192.168.0.0/24"]`, 200)
	consoleAPI(t, h, "approve", consoleApproval(id, "lan"), 200)
	id = consoleRouteJoin(t, h, `"roles":["service"],"exit_node":true`, 200)
	consoleAPI(t, h, "approve", consoleApproval(id, "wan"), 200)
	s := h.State
	snap := s.snapshot.Load()
	gw := snap.byAddr[snap.byName["gw"]]
	reg := netTestOnline(t, s, gw, 3128)
	if rows := list(); len(rows) != 3 || rows[0].Online || rows[1].Name != "lan" || rows[1].ExitNode ||
		rows[2].Name != "wan" || !rows[2].ExitNode || len(rows[2].Routes) != 0 {
		t.Fatal(rows)
	}
	netTestOnline(t, s, gw, 8888)
	if rows := list(); rows[0].Name != "gw" || !rows[0].Online || rows[0].ExitPort != 8888 || !rows[0].ExitNode ||
		!slices.Equal(rows[0].Routes, []string{"10.0.0.0/25"}) {
		t.Fatal(rows)
	}
	if b := consoleAPI(t, h, "services", "", 200); !strings.Contains(b, "gw.liner:3128") || strings.Contains(b, "8888") {
		t.Fatal(b)
	}
	id = consoleSubmit(t, h)
	pc := consoleDecode(t, consoleAPI(t, h, "approve", fmt.Sprintf(`{"id":%q,"name":"pc","roles":["access"]}`, id), 200))
	if !slices.Equal(pc.AvailableRoutes, []string{"10.0.0.0/25", "192.168.0.0/24"}) {
		t.Fatal(pc.AvailableRoutes)
	}
	self := func() consoleJoinResult {
		t.Helper()
		req := consoleRequest("self", "", "")
		req.SetBasicAuth("pc.liner", netTestToken)
		return consoleDecode(t, consoleCheck(t, h, req, 200))
	}
	for _, tc := range []struct {
		allow string
		want  []string
	}{
		{"@own", []string{"192.168.0.0/24"}},
		{"", []string{}},
		{"gw", []string{"10.0.0.0/25"}},
		{"@home", []string{"10.0.0.0/25"}},
	} {
		consoleAPI(t, h, "set", fmt.Sprintf(`{"name":"pc","allow":%q}`, tc.allow), 200)
		if got := self().AvailableRoutes; got == nil || !slices.Equal(got, tc.want) {
			t.Fatalf("%q: got %#v want %#v", tc.allow, got, tc.want)
		}
	}
	for _, name := range []string{"missing", "lan", ""} {
		consoleAPI(t, h, "set", fmt.Sprintf(`{"name":"pc","exit":%q}`, name), 400)
	}
	consoleAPI(t, h, "set", `{"name":"pc","exit":"gw"}`, 200)
	snap = s.snapshot.Load()
	consoleAPI(t, h, "set", `{"name":"gw","routes":["10.0.0.64/26"]}`, 200)
	if old := h.approved(snap, snap.byAddr[snap.byName["pc"]], false); !slices.Equal(old.AvailableRoutes, []string{"10.0.0.0/25"}) {
		t.Fatal("mixed snapshots", old.AvailableRoutes)
	}
	pc = consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200))
	if pc.Exit != "gw" || !slices.Equal(pc.AvailableRoutes, []string{"10.0.0.64/26"}) {
		t.Fatal("stale poll", pc.Exit, pc.AvailableRoutes)
	}
	consoleAPI(t, h, "set", `{"name":"gw","exit_node":false}`, 200)
	if pc = self(); pc.Exit != "" || len(pc.AvailableRoutes) != 1 || !list()[0].Online {
		t.Fatal("lost remaining route or kept full exit")
	}
	j := consoleDecode(t, consoleAPI(t, h, "set", `{"name":"gw","routes":[]}`, 200))
	if j.ExitPort != 8888 || j.ExitNode || len(j.Routes) != 0 || !slices.Equal(j.Ports, []uint16{3128}) {
		t.Fatal("incorrect withdrawal", j.ConsoleGrant)
	}
	if _, ok := s.exits.Load("gw"); ok || len(list()) != 2 || len(self().AvailableRoutes) != 0 {
		t.Fatal("exit still present")
	}
	if r, _ := s.services.Load(reg.md.Address); r != reg {
		t.Fatal("service detached")
	}
	consoleAPI(t, h, "set", `{"name":"pc","allow":"*","exit":"wan"}`, 200)
	consoleAPI(t, h, "set", `{"name":"pc","exit":"none"}`, 200)
	if self().Exit != "" {
		t.Fatal("exit not cleared")
	}
	consoleAPI(t, h, "set", `{"name":"pc","exit":"wan"}`, 200)
	consoleAPI(t, h, "revoke", `{"name":"wan"}`, 200)
	reloaded, _, err := LoadNet(cfg, netTestDialers())
	if err != nil {
		t.Fatal(err)
	}
	snap = reloaded.snapshot.Load()
	if snap.byAddr[snap.byName["pc"]].exit != "" || snap.byAddr[gw.address].exitPort != 8888 || len(snap.routes) != 1 {
		t.Fatal("incorrect persisted exits")
	}
}

func TestConsoleTunRoutes(t *testing.T) {
	cfg := newNetConfig(t)
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netGatewayRows())
	h := testConsole(t, cfg)
	const fields = `"roles":["service","access"],"routes":["10.0.0.0/24"]`
	id := consoleRouteJoin(t, h, fields, 200)
	const alias = "10.202.1.0/24"
	body := fmt.Sprintf(`{"id":%q,"name":"pc","roles":["service","access"],"routes":["10.0.0.0/24 via `+alias+`"],"allow":"*"}`, id)
	consoleAPI(t, h, "approve", body, 200)
	all := []string{"10.0.0.0/24", alias}
	if got := changeSelf(t, h); got.TunRoutes != nil || !slices.Equal(got.AvailableRoutes, all) {
		t.Fatal("ordinary self changed")
	}
	check := func(got consoleJoinResult) {
		t.Helper()
		if !slices.Equal(got.AvailableRoutes, all) || !slices.Equal(got.TunRoutes, all[:1]) {
			t.Fatalf("unexpected proxy and TUN routes: %v %v", got.AvailableRoutes, got.TunRoutes)
		}
	}
	check(consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id+"?tun=1", "", consolePair), 200)))
	self := func() consoleJoinResult {
		r := consoleRequest("self?tun=1", "", "")
		r.SetBasicAuth("pc.liner", netTestToken)
		return consoleDecode(t, consoleCheck(t, h, r, 200))
	}
	check(self())
	r := changeRequest(fields)
	r.URL.RawQuery = "tun=1"
	r.RequestURI = r.URL.RequestURI()
	check(consoleDecode(t, consoleCheck(t, h, r, 200)))
	consoleAPI(t, h, "set", `{"name":"pc","allow":"pc"}`, 200)
	if got := self(); !slices.Equal(got.AvailableRoutes, []string{alias}) || got.TunRoutes == nil || len(got.TunRoutes) != 0 {
		t.Fatal("expected explicit empty TUN routes with only a self alias")
	}
}

func TestConsoleRoutesLearned(t *testing.T) {
	h := testAdvertiseConsole(t)
	const exits = `[{"name":"nas","routes":[],"exit_node":true,"exit_port":3128,"online":false}]`
	check := func(learned, conflicts string) {
		t.Helper()
		raw := consoleAPI(t, h, "routes", "", 200)
		var out map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &out); err != nil || string(out["items"]) != exits ||
			string(out["learned"]) != learned || string(out["conflicts"]) != conflicts {
			t.Fatal(raw)
		}
	}
	check(`[]`, `[]`)
	testOnlineRelay(t, h.State, "nas", testRelaySession)
	testOnlineRelay(t, h.State, "box", testRelaySession)
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	consoleCheck(t, h, advertiseRequest("box", advertiseBody(1, testDBRoute,
		`{"name":"nas","hops":1,"path":["branch.example"]}`,
		`{"name":"app","hops":2,"path":["leaf.example","branch.example"]}`)), 204)
	check(`[{"name":"app","next_hop":"box","hops":2,"path":["leaf.example","branch.example"]},{"name":"db","next_hop":"nas","hops":1,"path":["child.example"]}]`,
		`[{"name":"db","next_hop":"box","owner":"nas"},{"name":"nas","next_hop":"box","owner":"local"}]`)
	consoleAPI(t, h, "set", `{"name":"box","relay":""}`, 200)
	check(`[{"name":"db","next_hop":"nas","hops":1,"path":["child.example"]}]`, `[]`)
}
