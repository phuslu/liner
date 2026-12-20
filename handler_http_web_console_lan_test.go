package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestConsoleLANViews(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.200.0.0/16"
	home := c.Groups["home"]
	home.LAN = "10.201.0.0/24"
	c.Groups["home"] = home
	c.Groups["work"] = HTTPConsoleGroup{Subnet: "240.2.0.0/16"}
	h := testConsole(t, cfg)
	want := []consoleSubnet{
		{Name: "default", Subnet: c.Subnet, LAN: c.LAN},
		{Name: "home", Subnet: home.Subnet, LAN: home.LAN},
		{Name: "work", Subnet: "240.2.0.0/16"},
	}
	id := consoleSubmit(t, h)
	approve := fmt.Sprintf(`{"id":%q,"name":"pc","roles":["access"]}`, id)
	self := consoleRequest("self", "", "")
	self.SetBasicAuth("pc.liner", netTestToken)
	for _, body := range []string{
		consoleAPI(t, h, "approve", approve, 200),
		consoleCheck(t, h, consoleRequest("join/"+id, "", consolePair), 200),
		consoleCheck(t, h, self, 200),
	} {
		j := consoleDecode(t, body)
		if !slices.Equal(j.Groups, want) || strings.Count(body, `"lan":`) != 2 || len(j.AvailableRoutes) != 0 {
			t.Fatal("incorrect LAN metadata or duplicated as exit routes")
		}
	}
	if data := string(must(os.ReadFile(c.DeviceTable))); strings.Contains(data, "10.200.") || strings.Contains(data, "10.201.") {
		t.Fatal("LAN mapping persisted in device table")
	}
	list := consoleAPI(t, h, "groups", "", 200)
	if strings.Count(list, `"lan":`) != 2 {
		t.Fatal("empty LAN must be omitted")
	}
	admin := filepath.Join(t.TempDir(), "admin")
	writeNetFile(t, admin, consoleAdminToken)
	t.Setenv("LINER_TOKEN_FILE", admin)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/console/api/groups" || consoleBearer(r) != consoleAdminToken {
			t.Error("expected administrator group request")
		}
		fmt.Fprint(w, list)
	}))
	defer srv.Close()
	t.Setenv("LINER_SERVER", srv.URL)
	out := runCtl(srv, 0, "list", "groups")
	out.check(t, 0)
	if !strings.Contains(out.out, "LAN") || !strings.Contains(out.out, home.LAN) || !strings.Contains(out.out, c.LAN) {
		t.Fatal("missing LAN column")
	}
	out = runCtl(srv, 0, "list", "groups", "--group", "work")
	out.check(t, 0)
	if strings.Contains(out.out, "LAN") || !strings.Contains(out.out, "work") {
		t.Fatal("unexpected LAN column without configured prefixes")
	}
	out = runCtl(srv, 0, "list", "groups", "--json")
	out.check(t, 0)
	var groups []consoleSubnet
	if json.Unmarshal([]byte(out.out), &groups) != nil || !slices.Equal(groups, want) {
		t.Fatal("incorrect group JSON")
	}
}

func TestConsoleLANRouteConflict(t *testing.T) {
	cfg := newNetConfig(t)
	cfg.Https[0].Web[0].Console.LAN = "10.201.0.0/16"
	h := testConsole(t, cfg)
	const fields = `"roles":["service"],"routes":["10.200.0.0/15"]`
	id := consoleRouteJoin(t, h, fields, 200)
	body := consoleApproval(id, "pc")
	consoleAPI(t, h, "approve", body, 409)
	consoleAPI(t, h, "approve", `{"routes":["10.200.0.0/16"],`+body[1:], 200)
	j := submitConsoleChange(t, h, fields)
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 409)
	if got := changeSelf(t, h); !slices.Equal(got.Routes, []string{"10.200.0.0/16"}) {
		t.Fatal("conflicting change replaced original routes")
	}
	k := issueConsoleKey(t, h, `{"name":"edge","roles":["service"],"routes":["10.201.1.0/24"],"ports":[22]}`, 200)
	joinWithKey(t, h, k.Key, keyJoinBody(`"roles":["service"],"routes":["10.201.1.0/24"]`), 409)
	if keys := listConsoleKeys(t, h); len(keys) != 1 || keys[0].Used {
		t.Fatal("LAN conflict spent key")
	}
	joinWithKey(t, h, k.Key, keyJoinBody(`"roles":["service"],"ports":[22]`), 200)
}
