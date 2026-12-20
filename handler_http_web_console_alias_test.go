package main

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func checkConsoleAliasViews(t *testing.T, h *HTTPWebConsoleHandler, name string, want ...string) {
	t.Helper()
	for _, path := range []string{"devices", "routes"} {
		var out consoleList[consoleRoute]
		if err := json.Unmarshal([]byte(consoleAPI(t, h, path, "", 200)), &out); err != nil {
			t.Fatal(err)
		}
		i := slices.IndexFunc(out.Items, func(r consoleRoute) bool { return r.Name == name })
		if i < 0 {
			t.Fatalf("%s missing from %s", name, path)
		}
		if got := out.Items[i].Routes; !slices.Equal(got, want) {
			t.Fatalf("%s %s: got %v, want %v", path, name, got, want)
		}
	}
}

func TestConsoleAliasViews(t *testing.T) {
	cfg := newNetConfig(t)
	// Start with the legacy header, before any exit columns were required.
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netTestRows())
	h := testConsole(t, cfg)
	const alias = "192.168.1.0/24 via 10.202.1.0/24"
	const plain = "172.16.0.0/24"
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["192.168.0.0/23","172.16.0.0/24"]`, 200)
	approve := func(routes string, status int) consoleJoinResult {
		t.Helper()
		body := fmt.Sprintf(`{"id":%q,"name":"gw","group":"home","roles":["service"],"routes":%s}`, id, routes)
		raw := consoleAPI(t, h, "approve", body, status)
		if status != 200 {
			return consoleJoinResult{}
		}
		return consoleDecode(t, raw)
	}
	for _, bad := range []string{
		`["10.202.1.0/24 via 192.168.1.0/24"]`,
		`["192.168.1.0/24 via 10.202.1.0/25"]`,
		`["192.168.1.0/24 via 10.202.1.0/24|172.16.0.0/24"]`,
		`["192.168.1.0/24 via 10.202.1.0/24","192.168.1.128/25 via 10.203.1.128/25"]`,
	} {
		approve(bad, 400)
	}
	j := approve(`["192.168.1.0/24 via 10.202.1.0/24","172.16.0.0/24"]`, 200)
	if j.ConsoleGrant == nil || !slices.Equal(j.Routes, []string{plain, alias}) {
		t.Fatal("approval did not return mappings in real prefix order")
	}
	checkConsoleAliasViews(t, h, "gw", plain, alias)
	if g := pollKeyGrant(t, h, id); !slices.Equal(g.Routes, []string{plain, "192.168.1.0/24"}) {
		t.Fatal("pickup did not return real routes", g.Routes)
	}
	id = consoleRouteJoin(t, h, `"roles":["service"],"routes":["192.168.1.0/24"]`, 200)
	body := fmt.Sprintf(`{"id":%q,"name":"edge","roles":["service"],"routes":["192.168.1.0/24 via 10.203.1.0/24"]}`, id)
	consoleAPI(t, h, "approve", body, 200)
	id = consoleSubmit(t, h)
	body = fmt.Sprintf(`{"id":%q,"name":"pc","roles":["access"]}`, id)
	consoleAPI(t, h, "approve", body, 200)
	poll := consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200))
	if !slices.Equal(poll.AvailableRoutes, []string{"10.202.1.0/24", "10.203.1.0/24", plain}) {
		t.Fatal("unexpected access pickup", poll.AvailableRoutes)
	}
	for _, tc := range []struct {
		allow string
		want  []string
	}{
		{"@home", []string{"10.202.1.0/24", plain}},
		{"@own", []string{"10.203.1.0/24"}},
		{"gw", []string{"10.202.1.0/24", plain}},
		{"", []string{}},
		{"*", []string{"10.202.1.0/24", "10.203.1.0/24", plain}},
	} {
		consoleAPI(t, h, "set", fmt.Sprintf(`{"name":"pc","allow":%q}`, tc.allow), 200)
		if got := changeSelf(t, h).AvailableRoutes; got == nil || !slices.Equal(got, tc.want) {
			t.Errorf("allow %q: got %v, want %v", tc.allow, got, tc.want)
		}
	}
	consoleAPI(t, h, "revoke", `{"name":"edge"}`, 200)
	const moved = "192.168.1.0/24 via 10.204.1.0/24"
	j = consoleDecode(t, consoleAPI(t, h, "set", `{"name":"gw","routes":["`+moved+`","`+plain+`"]}`, 200))
	if j.ConsoleGrant == nil || !slices.Equal(j.Routes, []string{plain, moved}) {
		t.Fatal("set lost mapping")
	}
	consoleAPI(t, h, "set", `{"name":"gw","address":"240.1.0.19","routes":["`+moved+`","`+plain+`"]}`, 200)
	checkConsoleAliasViews(t, h, "gw", plain, moved)
	consoleAPI(t, h, "set", `{"name":"gw","address":"240.1.0.20"}`, 200)
	data, err := os.ReadFile(cfg.Https[0].Web[0].Console.DeviceTable)
	if err != nil || !strings.Contains(string(data), ","+plain+"|"+moved+",") {
		t.Fatal("device table missing mixed route column", err)
	}
	h = testConsole(t, cfg)
	checkConsoleAliasViews(t, h, "gw", plain, moved)
	req := consoleRequest("self", "", "")
	req.SetBasicAuth("nas.liner", netTestToken)
	legacy := consoleDecode(t, consoleCheck(t, h, req, 200))
	if legacy.ConsoleGrant == nil || legacy.ExitPort != 0 || len(legacy.Routes) != 0 ||
		!slices.Equal(legacy.AvailableRoutes, []string{"10.204.1.0/24", plain}) {
		t.Fatalf("legacy device after reload: grant=%v, available routes=%v", legacy.ConsoleGrant, legacy.AvailableRoutes)
	}
	if got := changeSelf(t, h).AvailableRoutes; !slices.Equal(got, []string{"10.204.1.0/24", plain}) {
		t.Fatal("additional direct route advertised after reload", got)
	}
	consoleAPI(t, h, "set", `{"name":"gw","routes":["192.168.1.0/24"]}`, 200)
	h = testConsole(t, cfg)
	checkConsoleAliasViews(t, h, "gw", "192.168.1.0/24")
	if got := changeSelf(t, h).AvailableRoutes; !slices.Equal(got, []string{"192.168.1.0/24"}) {
		t.Fatal("plain replacement retained an alias", got)
	}
}

func TestConsoleAliasConflict(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.201.0.0/16"
	writeNetFile(t, c.DeviceTable, netGatewayRows())
	h := testConsole(t, cfg)
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["10.0.0.0/24"]`, 200)
	approve := func(name, route string, status int) {
		t.Helper()
		consoleAPI(t, h, "approve", fmt.Sprintf(`{"id":%q,"name":%q,"roles":["service"],"routes":[%q]}`, id, name, route), status)
	}
	approve("pc", "10.0.0.0/24", 409)
	approve("pc", "10.0.0.0/24 via 10.201.1.0/24", 409)
	const mapped = "10.0.0.0/24 via 10.202.1.0/24"
	approve("pc", mapped, 200)
	id = consoleRouteJoin(t, h, `"roles":["service"],"routes":["192.168.1.0/24","10.202.1.0/24"]`, 200)
	approve("edge", "10.202.1.128/25", 409)
	approve("edge", "192.168.1.128/25 via 10.202.1.128/25", 409)
	approve("edge", "192.168.1.0/24 via 10.0.0.0/24", 409)
	approve("edge", "192.168.1.0/24 via 10.203.1.0/24", 200)
	for _, route := range []string{
		"10.0.0.0/24", "10.0.0.0/24 via 10.201.0.0/24", "10.0.0.128/25 via 10.203.1.0/25",
	} {
		consoleAPI(t, h, "set", fmt.Sprintf(`{"name":"pc","routes":[%q]}`, route), 409)
	}
	consoleAPI(t, h, "set", `{"name":"pc","routes":["10.202.1.0/24 via 10.205.1.0/24"]}`, 400)
	checkConsoleAliasViews(t, h, "pc", mapped)
	checkConsoleAliasViews(t, testConsole(t, cfg), "pc", mapped)
}

func TestConsoleAliasKey(t *testing.T) {
	cfg := newNetConfig(t)
	h := testConsole(t, cfg)
	const bound = "172.19.208.0/21 via 10.202.40.0/21"
	const fields = `"roles":["service"],"routes":["` + bound + `"]`
	consoleRouteJoin(t, h, fields, 400)
	issueConsoleKey(t, h, `{"name":"pc","roles":["service"],"routes":["172.19.208.0/21 via 10.202.40.0/22"]}`, 400)
	issueConsoleKey(t, h, `{"name":"pc","roles":["service"],"routes":["`+bound+`","10.202.41.0/24"]}`, 409)
	k := issueConsoleKey(t, h, `{"name":"pc",`+fields+`}`, 200)
	keys := listConsoleKeys(t, h)
	if len(keys) != 1 || !slices.Equal(k.Routes, []string{bound}) || !slices.Equal(keys[0].Routes, k.Routes) {
		t.Fatal("missing key mapping")
	}
	joinWithKey(t, h, k.Key, keyJoinBody(fields), 400)
	joinWithKey(t, h, k.Key, keyJoinBody(`"roles":["service"],"routes":["10.202.45.0/24"]`), 403)
	// A conflicting visible prefix was assigned after issuance.
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["10.202.40.0/24"]`, 200)
	consoleAPI(t, h, "approve", consoleApproval(id, "other"), 200)
	joinWithKey(t, h, k.Key, keyJoinBody(`"roles":["service"],"routes":["172.19.208.0/21"]`), 409)
	if keys := listConsoleKeys(t, h); len(keys) != 1 || keys[0].Used {
		t.Fatal("conflict spent key")
	}
	body := keyJoinBody(`"roles":["service"],"routes":["172.19.213.128/25"]`)
	id = joinWithKey(t, h, k.Key, body, 200)
	if joinWithKey(t, h, k.Key, body, 200) != id {
		t.Fatal("retry changed join ID")
	}
	if g := pollKeyGrant(t, h, id); !slices.Equal(g.Routes, []string{"172.19.213.128/25"}) {
		t.Fatal("wrong device grant", g.Routes)
	}
	const mapped = "172.19.213.128/25 via 10.202.45.128/25"
	checkConsoleAliasViews(t, h, "pc", mapped)
	checkConsoleAliasViews(t, testConsole(t, cfg), "pc", mapped)
}

func TestConsoleAliasChange(t *testing.T) {
	cfg := newNetConfig(t)
	h := testConsole(t, cfg)
	const initial = "192.168.1.0/24 via 10.202.1.0/24"
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["192.168.1.0/24"]`, 200)
	consoleAPI(t, h, "approve", fmt.Sprintf(`{"id":%q,"name":"pc","roles":["service"],"routes":[%q]}`, id, initial), 200)
	consoleCheck(t, h, changeRequest(`"roles":["service"],"routes":["`+initial+`"]`), 400)
	if got := changeSelf(t, h).Routes; !slices.Equal(got, []string{"192.168.1.0/24"}) {
		t.Fatal("unexpected self routes", got)
	}
	g := directConsoleChange(t, h, `"roles":["service"],"routes":["192.168.1.128/25","192.168.1.0/26"]`)
	if !slices.Equal(g.Routes, []string{"192.168.1.0/26", "192.168.1.128/25"}) {
		t.Fatal("unexpected direct grant", g.Routes)
	}
	current := []string{"192.168.1.0/26 via 10.202.1.0/26", "192.168.1.128/25 via 10.202.1.128/25"}
	checkConsoleAliasViews(t, h, "pc", current...)
	// Adding a port requires approval. Omitted routes in the approval inherit the mapping.
	const expand = `"roles":["service"],"ports":[22],"routes":["192.168.1.192/26"]`
	j := submitConsoleChange(t, h, expand)
	p := changePending(t, h, 1)[0]
	if p.Current == nil || !slices.Equal(p.Current.Routes, current) || !slices.Equal(p.Routes, []string{"192.168.1.192/26"}) {
		t.Fatal("pending change mixed declaration and current mappings")
	}
	got := consoleDecode(t, consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 200))
	const inherited = "192.168.1.192/26 via 10.202.1.192/26"
	if got.ConsoleGrant == nil || !slices.Equal(got.Routes, []string{inherited}) {
		t.Fatal("approval lost narrowed mapping")
	}
	if g := pollKeyGrant(t, h, j.ID); !slices.Equal(g.Routes, []string{"192.168.1.192/26"}) {
		t.Fatal("change pickup did not return real prefix", g.Routes)
	}
	j = submitConsoleChange(t, h, `"roles":["service"],"ports":[22,80],"routes":["192.168.1.192/26"]`)
	const moved = "192.168.1.192/26 via 10.203.1.64/26"
	consoleAPI(t, h, "set", `{"name":"pc","routes":["`+moved+`"]}`, 200)
	if p := changePending(t, h, 1)[0]; p.Current == nil || !slices.Equal(p.Current.Routes, []string{inherited}) {
		t.Fatal("alias edit changed pending snapshot")
	}
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 409)
	h = testConsole(t, cfg)
	checkConsoleAliasViews(t, h, "pc", moved)
	if got := changeSelf(t, h); !slices.Equal(got.Ports, []uint16{22}) || !slices.Equal(got.Routes, []string{"192.168.1.192/26"}) {
		t.Fatal("stale approval changed device capabilities")
	}
}
