package main

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"testing"
)

func consoleNamesRequest(name string) *http.Request {
	r := consoleRequest("names", "", "")
	r.SetBasicAuth(name+".liner", netTestToken)
	return r
}

func checkConsoleNames(t *testing.T, h *HTTPWebConsoleHandler, name string, want ...[2]string) {
	t.Helper()
	body := consoleCheck(t, h, consoleNamesRequest(name), 200)
	var out map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &out); err != nil || len(out) != 2 || string(out["ttl"]) != "30" {
		t.Fatalf("%s: expected only ttl=30 and items", name)
	}
	var items []map[string]string
	if err := json.Unmarshal(out["items"], &items); err != nil || items == nil {
		t.Fatalf("%s: expected an items array", name)
	}
	if len(items) != len(want) {
		t.Fatalf("%s: got %d names, want %d", name, len(items), len(want))
	}
	for i, item := range items {
		if len(item) != 2 || item["name"] != want[i][0] || item["address"] != want[i][1] {
			t.Fatalf("%s: item %d should contain only name=%s and address=%s", name, i, want[i][0], want[i][1])
		}
	}
}

func TestConsoleNamesAuth(t *testing.T) {
	cfg := newNetConfig(t)
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netGatewayRows())
	h := testConsole(t, cfg)

	consoleCheck(t, h, consoleRequest("names", "", ""), 401)
	consoleAPI(t, h, "names", "", 401)
	consoleCheck(t, h, consoleNamesRequest("unknown"), 401)
	r := consoleNamesRequest("desk")
	r.SetBasicAuth("desk.liner", consolePair)
	consoleCheck(t, h, r, 401)
	r.SetBasicAuth("desk", netTestToken)
	consoleCheck(t, h, r, 401)
	r.Header.Set("Authorization", "Basic !!!")
	consoleCheck(t, h, r, 401)
	r = consoleNamesRequest("desk")
	r.Header.Set("Proxy-Authorization", r.Header.Get("Authorization"))
	r.Header.Del("Authorization")
	consoleCheck(t, h, r, 401)
	r = consoleNamesRequest("desk")
	r.Header.Add("Authorization", r.Header.Get("Authorization"))
	consoleCheck(t, h, r, 401)
	consoleCheck(t, h, consoleNamesRequest("nas"), 403)

	r = consoleNamesRequest("desk")
	r.TLS.HandshakeComplete = false
	consoleCheck(t, h, r, 425)
	r.TLS = nil
	consoleCheck(t, h, r, 425)
	r.Header.Del("Authorization")
	consoleCheck(t, h, r, 425)
	for _, method := range []string{"POST", "HEAD"} {
		r = consoleNamesRequest("desk")
		r.Method = method
		consoleCheck(t, h, r, 404)
	}

	snap := h.State.snapshot.Load()
	desk := snap.byAddr[snap.byName["desk"]]
	if desk.recent.Load() != nil {
		t.Fatal("rejected requests recorded a successful desk authentication")
	}
	checkConsoleNames(t, h, "desk") // No group has a LAN.
	if last := desk.recent.Load(); last == nil || last.ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatal("expected the peer address despite X-Forwarded-For")
	}

	r = consoleRequest("self", "", "")
	r.SetBasicAuth("nas.liner", netTestToken)
	if j := consoleDecode(t, consoleCheck(t, h, r, 200)); j.ConsoleGrant == nil || j.Name != "nas" || j.Address != "240.1.0.10" {
		t.Fatal("service-only device lost its self grant")
	}
}

func TestConsoleNamesScope(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.LAN = "10.200.0.0/16"
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/24", LAN: "10.201.0.0/24"}
	c.Groups["lab"] = HTTPConsoleGroup{Subnet: "240.2.40.0/21", LAN: "172.19.208.0/21"}
	c.Groups["work"] = HTTPConsoleGroup{Subnet: "240.3.0.0/24"}
	writeNetFile(t, c.DeviceTable, netGatewayRows()+
		"pc,"+consoleDigest(netTestToken)+",default,240.128.7.9,1,1,22|443,@home|nas,,0,,\n"+
		"mid,"+testNetDigest+",lab,240.2.45.0,1,0,80,,,0,,\n"+
		"hidden,"+consoleDigest(netTestToken)+",work,240.3.0.12,1,1,22,nas,,0,,\n"+
		"disabled,"+testNetDigest+",home,240.1.0.12,0,1,22,,,0,,\n"+
		"empty,"+testNetDigest+",home,240.1.0.13,1,0,,,,0,,\n"+
		"gateway,"+testNetDigest+",home,240.1.0.14,1,0,,,,1,,3128\n")
	h := testConsole(t, cfg)
	box := [2]string{"box.liner", "10.201.0.11"}
	mid := [2]string{"mid.liner", "172.19.213.0"}
	nas := [2]string{"nas.liner", "10.201.0.10"}
	pc := [2]string{"pc.liner", "10.200.7.9"}

	// All services are offline. Overlapping grants and multiple ports still yield one item per name.
	checkConsoleNames(t, h, "desk", box, mid, nas, pc)
	checkConsoleNames(t, h, "pc", box, nas)
	checkConsoleNames(t, h, "hidden", nas) // Only the target needs a LAN.
	snap := h.State.snapshot.Load()
	netTestOnline(t, h.State, snap.byAddr[snap.byName["nas"]], 22)
	checkConsoleNames(t, h, "desk", box, mid, nas, pc)

	consoleAPI(t, h, "set", `{"name":"pc","allow":"@own|mid"}`, 200)
	checkConsoleNames(t, h, "pc", mid, pc)
	consoleAPI(t, h, "set", `{"name":"pc","allow":""}`, 200)
	checkConsoleNames(t, h, "pc")
	consoleAPI(t, h, "set", `{"name":"pc","allow":"nas|box"}`, 200)
	checkConsoleNames(t, h, "pc", box, nas)
	consoleAPI(t, h, "set", `{"name":"box","address":"240.1.0.25"}`, 200)
	checkConsoleNames(t, h, "pc", [2]string{"box.liner", "10.201.0.25"}, nas)
	consoleAPI(t, h, "set", `{"name":"box","ports":[]}`, 200)
	checkConsoleNames(t, h, "pc", nas)
	consoleAPI(t, h, "revoke", `{"name":"nas"}`, 200)
	checkConsoleNames(t, h, "pc")
	consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
	consoleCheck(t, h, consoleNamesRequest("pc"), 401)
}
