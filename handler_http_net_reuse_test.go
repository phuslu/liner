package main

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestNetNameReuse(t *testing.T) {
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	home := c.Groups["home"]
	home.LAN = "10.201.0.0/24"
	c.Groups["home"] = home
	writeNetFile(t, c.DeviceTable, strings.Replace(netTestRows(), "240.1.0.11", "240.1.0.1", 1))
	h := testConsole(t, cfg)
	addr := netip.MustParseAddr("240.1.0.1")
	// Withdraw ports first. A cached answer can still point at the old address.
	consoleAPI(t, h, "set", `{"name":"box","ports":[]}`, 200)
	before := time.Now()
	consoleAPI(t, h, "set", `{"name":"box","address":"240.1.0.3"}`, 200)
	if until := h.State.reuseAfter[addr]; until.Before(before.Add(30*time.Second)) || until.After(time.Now().Add(30*time.Second)) {
		t.Fatal("address hold does not match the published TTL")
	}
	const request = `{"name":"box","address":"240.1.0.1"}`
	consoleAPI(t, h, "set", request, 409)
	issueConsoleKey(t, h, `{"name":"new","group":"home","roles":["access"],"address":"240.1.0.1"}`, 409)
	consoleAPI(t, h, "set", `{"name":"box","address":"auto"}`, 200)
	if got := h.State.snapshot.Load().byName["box"]; got != addr.Next() {
		t.Fatal("auto allocation did not skip cached address", got)
	}
	h.State.reuseAfter[addr] = time.Now().Add(-time.Second)
	consoleAPI(t, h, "set", request, 200)
	if _, ok := h.State.reuseAfter[addr]; ok {
		t.Fatal("expired address hold retained")
	}

	// Even a static reservation must wait before a new device takes the name.
	consoleAPI(t, h, "revoke", `{"name":"nas"}`, 200)
	id := consoleRouteJoin(t, h, `"roles":["service"],"ports":[22]`, 200)
	consoleAPI(t, h, "approve", `{"name":"nas","id":"`+id+`","group":"home","roles":["service"]}`, 409)
	consoleAPI(t, h, "revoke", `{"name":"desk"}`, 200)
	if _, ok := h.State.reuseAfter[netip.MustParseAddr("240.128.0.10")]; ok {
		t.Fatal("group without LAN acquired an address hold")
	}
}
