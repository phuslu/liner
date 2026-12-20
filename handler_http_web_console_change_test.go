package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const changeGatewayToken = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeea"

func testChangeConsole(t *testing.T) *HTTPWebConsoleHandler {
	t.Helper()
	cfg := newNetConfig(t)
	c := cfg.Https[0].Web[0].Console
	c.DefaultAllow = new("@own")
	// Both addresses are occupied. A change must update the existing row.
	c.Groups["home"] = HTTPConsoleGroup{Subnet: "240.1.0.0/30"}
	writeNetFile(t, c.DeviceTable, netDeviceHeader+"\n"+
		"gw,"+consoleDigest(changeGatewayToken)+",home,240.1.0.1,1,0,443,,10.2.0.0/24,1,,8123\n"+
		"pc,"+consoleDigest(netTestToken)+",home,240.1.0.2,1,1,22|80,gw,10.1.0.0/24,1,gw,8888\n")
	return testConsole(t, cfg)
}

func changeRequest(fields string) *http.Request {
	r := consoleRequest("join", fmt.Sprintf(`{"pairing_sha256":%q,%s}`, consoleDigest(consolePair), fields), "")
	r.SetBasicAuth("pc.liner", netTestToken)
	return r
}

func changeSelf(t *testing.T, h *HTTPWebConsoleHandler) consoleJoinResult {
	t.Helper()
	r := consoleRequest("self", "", "")
	r.SetBasicAuth("pc.liner", netTestToken)
	j := consoleDecode(t, consoleCheck(t, h, r, 200))
	if j.Status != "approved" || j.ConsoleGrant == nil || j.Name != "pc" {
		t.Fatal("missing device grant")
	}
	return j
}

func changePending(t *testing.T, h *HTTPWebConsoleHandler, count int) []consolePending {
	t.Helper()
	b := consoleAPI(t, h, "pending", "", 200)
	var out consoleList[consolePending]
	if json.Unmarshal([]byte(b), &out) != nil || out.Items == nil || len(out.Items) != count || strings.Contains(b, "sha256") {
		t.Fatalf("invalid pending list, got %d items, want %d", len(out.Items), count)
	}
	for _, item := range out.Items {
		switch item.Type {
		case "join":
			if item.Current != nil {
				t.Fatal("new join included a device grant")
			}
		case "change":
			if item.Current == nil {
				t.Fatal("missing original device grant")
			}
		default:
			t.Fatal("unknown pending type")
		}
	}
	return out.Items
}

func submitConsoleChange(t *testing.T, h *HTTPWebConsoleHandler, fields string) consoleJoinResult {
	t.Helper()
	j := consoleDecode(t, consoleCheck(t, h, changeRequest(fields), 200))
	if j.Status != "pending" || len(j.ID) != 26 || len(j.Code) != 8 || j.ConsoleGrant != nil {
		t.Fatal("expected a pending change with ID and confirmation code")
	}
	return j
}

func directConsoleChange(t *testing.T, h *HTTPWebConsoleHandler, fields string) *ConsoleGrant {
	t.Helper()
	b := consoleCheck(t, h, changeRequest(fields), 200)
	j := consoleDecode(t, b)
	if strings.Contains(b, `"id":`) || strings.Contains(b, `"code":`) || !reflect.DeepEqual(j, changeSelf(t, h)) {
		t.Fatal("expected an immediate grant matching self without ID or code")
	}
	changePending(t, h, 0)
	return j.ConsoleGrant
}

func TestConsoleChangeModes(t *testing.T) {
	h := testChangeConsole(t)
	before := changeSelf(t, h)
	k := issueConsoleKey(t, h, `{"name":"box","roles":["service"],"ports":[22]}`, 200)
	body := string(must(json.Marshal(consoleJoinRequest{
		Host: "pc", Roles: []string{"service"}, Ports: []uint16{22}, PairingSHA256: consoleDigest(consolePair),
	})))
	if strings.Contains(body, "token_sha256") {
		t.Fatal("change encoded an empty token digest")
	}
	consoleCheck(t, h, consoleRequest("join", body, ""), 400)
	joinWithKey(t, h, k.Key, body, 400)
	r := keyJoinRequest(k.Key, body)
	r.SetBasicAuth("pc.liner", netTestToken)
	checkKeyRequest(t, h, r, 400)
	validJoin := keyJoinBody(`"roles":["service"],"ports":[22]`)
	r = keyJoinRequest(k.Key, validJoin)
	r.SetBasicAuth("pc.liner", netTestToken)
	checkKeyRequest(t, h, r, 400)
	for _, digest := range []string{`null`, `""`, fmt.Sprintf("%q", consoleDigest(changeGatewayToken))} {
		r = consoleRequest("join", `{"token_sha256":`+digest+","+body[1:], "")
		r.SetBasicAuth("pc.liner", netTestToken)
		consoleCheck(t, h, r, 400)
	}
	if !reflect.DeepEqual(before, changeSelf(t, h)) {
		t.Fatal("invalid submission changed device")
	}
	joinWithKey(t, h, k.Key, validJoin, 200)
	id := consoleSubmit(t, h)
	p := changePending(t, h, 1)[0]
	if p.ID != id || p.Type != "join" {
		t.Fatal("incorrect anonymous join in pending list")
	}
	r = consoleRequest("join", body, "")
	r.SetBasicAuth("pc.liner", netTestToken)
	if j := consoleDecode(t, consoleCheck(t, h, r, 200)); j.Status != "approved" || j.ID != "" || !reflect.DeepEqual(j, changeSelf(t, h)) {
		t.Fatal("device Basic did not select change mode")
	}
	if changePending(t, h, 1)[0].ID != id {
		t.Fatal("change disturbed pending join")
	}
}

func TestConsoleChangeIdentity(t *testing.T) {
	h := testChangeConsole(t)
	before := changeSelf(t, h)
	const fields = `"roles":["service"],"ports":[]`
	for _, tc := range []struct{ name, token string }{
		{"pc.liner", changeGatewayToken}, {"gw.liner", netTestToken}, {"missing.liner", netTestToken},
		{"pc.liner", consoleDigest(netTestToken)},
	} {
		r := changeRequest(fields)
		r.SetBasicAuth(tc.name, tc.token)
		consoleCheck(t, h, r, 401)
	}
	for _, extra := range []string{`"host":"gw"`, `"name":"gw"`, `"address":"240.1.0.1"`, `"group":"default"`, `"allow":"*"`, `"exit":"gw"`} {
		consoleCheck(t, h, changeRequest(fields+","+extra), 400)
	}
	changePending(t, h, 0)
	if !reflect.DeepEqual(before, changeSelf(t, h)) {
		t.Fatal("invalid change affected pc")
	}
	r := consoleRequest("self", "", "")
	r.SetBasicAuth("gw.liner", changeGatewayToken)
	if gw := consoleDecode(t, consoleCheck(t, h, r, 200)); gw.ConsoleGrant == nil || !gw.ExitNode || !slices.Equal(gw.Ports, []uint16{443}) {
		t.Fatal("invalid change affected gateway")
	}
}

func TestConsoleChangeLimits(t *testing.T) {
	h := testChangeConsole(t)
	r := consoleRequest("join", `{"roles":["service"],"ports":[22]}`, "")
	r.SetBasicAuth("pc.liner", netTestToken)
	consoleCheck(t, h, r, 400)
	for _, fields := range []string{
		`"roles":[]`, `"roles":["access"],"ports":[22]`, `"roles":["access"],"exit_node":true`,
		`"roles":["service"],"ports":[0]`, `"roles":["service"],"ports":[22,22]`,
		`"roles":["service"],"routes":["10.0.0.0/24","10.0.0.0/25"]`,
	} {
		consoleCheck(t, h, changeRequest(fields), 400)
	}
	var ports []uint16
	var routes []string
	for i := range 33 {
		ports = append(ports, uint16(i+1))
	}
	for i := range 17 {
		routes = append(routes, fmt.Sprintf("10.3.%d.0/24", i))
	}
	h = testChangeConsole(t)
	for _, tc := range []struct{ ports, routes, status int }{
		{33, 0, 400}, {32, 1, 400}, {31, 17, 400}, {32, 0, 200}, {31, 16, 200},
	} {
		in := consoleJoinRequest{
			Host: "pc", Roles: []string{"service"}, Ports: ports[:tc.ports], Routes: routes[:tc.routes],
			PairingSHA256: consoleDigest(consolePair),
		}
		r := consoleRequest("join", string(must(json.Marshal(in))), "")
		r.SetBasicAuth("pc.liner", netTestToken)
		b := consoleCheck(t, h, r, tc.status)
		if tc.status == 200 && consoleDecode(t, b).Status != "pending" {
			t.Fatal("expansion at capability limit did not require approval")
		}
	}
	changePending(t, h, 2)
}

func TestConsoleChangeShrink(t *testing.T) {
	h := testChangeConsole(t)
	want := changeSelf(t, h).ConsoleGrant
	want.Ports, want.Routes = []uint16{22}, []string{"10.1.0.128/25"}
	want.ExitNode = false
	const narrow = `"roles":["service","access"],"ports":[22],"routes":["10.1.0.128/25"]`
	for _, fields := range []string{narrow, narrow + `,"exit_port":8888`} {
		if got := directConsoleChange(t, h, fields); !reflect.DeepEqual(got, want) {
			t.Fatal("unexpected narrowed grant", got)
		}
	}
	want.Roles, want.Allow, want.Exit = []string{"service"}, "", ""
	if got := directConsoleChange(t, h, `"roles":["service"],"ports":[22],"routes":["10.1.0.128/25"]`); !reflect.DeepEqual(got, want) {
		t.Fatal("access withdrawal did not clear allow and exit", got)
	}
	want.Ports, want.Routes = []uint16{}, []string{}
	if got := directConsoleChange(t, h, `"roles":["service"],"ports":[]`); !reflect.DeepEqual(got, want) {
		t.Fatal("last capability withdrawal changed role or exit port", got)
	}
	j := submitConsoleChange(t, h, `"roles":["service","access"],"ports":[]`)
	b := fmt.Sprintf(`{"id":%q,"name":"pc","roles":["service","access"]}`, j.ID)
	consoleAPI(t, h, "approve", b, 200)
	want.Roles = []string{"service", "access"}
	if got := changeSelf(t, h).ConsoleGrant; !reflect.DeepEqual(got, want) {
		t.Fatal("adding access restored old permissions or applied default_allow", got)
	}
}

func TestConsoleChangeServiceAndExitPort(t *testing.T) {
	h := testChangeConsole(t)
	want := changeSelf(t, h).ConsoleGrant
	want.Roles, want.Ports, want.Routes, want.ExitNode = []string{"access"}, []uint16{}, []string{}, false
	if got := directConsoleChange(t, h, `"roles":["access"]`); !reflect.DeepEqual(got, want) {
		t.Fatal("service withdrawal changed access or lost exit port", got)
	}
	for _, fields := range []string{
		`"roles":["service"],"ports":[8888]`,
		`"roles":["service"],"exit_node":true,"exit_port":3128`,
		`"roles":["service"],"ports":[8888],"exit_node":true`,
		`"roles":["service"],"ports":[22],"exit_port":8888`,
	} {
		consoleCheck(t, h, changeRequest(fields), 400)
	}
	j := submitConsoleChange(t, h, `"roles":["service"],"exit_node":true`)
	if p := changePending(t, h, 1)[0]; p.ExitPort != 8888 || !p.ExitNode || !reflect.DeepEqual(p.Current, want) {
		t.Fatal("lost reserved port on service reapplication")
	}
	body := consoleApproval(j.ID, "pc")
	consoleAPI(t, h, "approve", `{"exit_port":3128,`+body[1:], 400)
	consoleAPI(t, h, "approve", body, 200)
	want.Roles, want.ExitNode, want.Allow, want.Exit = []string{"service"}, true, "", ""
	if got := changeSelf(t, h).ConsoleGrant; !reflect.DeepEqual(got, want) {
		t.Fatal("approval lost exit port or retained access", got)
	}
}

func TestConsoleChangeApproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testChangeConsole(t)
		before := changeSelf(t, h)
		const fields = `"roles":["service","access"],"ports":[22,443,8080],"routes":["10.1.0.0/23"]`
		j := submitConsoleChange(t, h, fields)
		p := changePending(t, h, 1)[0]
		if p.Type != "change" || p.ID != j.ID || p.Code != j.Code || p.Name != before.Name || p.Host != before.Name ||
			p.Address != before.Address || !reflect.DeepEqual(p.Current, before.ConsoleGrant) ||
			!slices.Equal(p.Roles, before.Roles) || !slices.Equal(p.Ports, []uint16{22, 443, 8080}) ||
			!slices.Equal(p.Routes, []string{"10.1.0.0/23"}) || p.ExitNode || p.ExitPort != 8888 {
			t.Fatal("incorrect pending identity, original grant or declaration")
		}
		poll := func() consoleJoinResult {
			t.Helper()
			time.Sleep(time.Second)
			return consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+j.ID, "", consolePair), 200))
		}
		consoleCheck(t, h, consoleRequest("join/"+j.ID, "", netTestToken), 404)
		if got := poll(); got.Status != "pending" || got.ConsoleGrant != nil {
			t.Fatal("pending change disclosed a grant")
		}
		r := consoleRequest("approve", consoleApproval(j.ID, "pc"), "")
		r.SetBasicAuth("gw.liner", changeGatewayToken)
		consoleCheck(t, h, r, 401)
		approve := func(extra string, status int) string {
			t.Helper()
			return consoleAPI(t, h, "approve", fmt.Sprintf(`{"id":%q,"name":"pc","roles":["service","access"],%s}`, j.ID, extra), status)
		}
		consoleAPI(t, h, "approve", consoleApproval(j.ID, "gw"), 400)
		for _, extra := range []string{
			`"address":"240.1.0.1"`, `"group":"default"`, `"ports":[80]`, `"routes":["10.1.0.0/22"]`,
			`"exit_node":true`, `"exit_port":3128`,
		} {
			approve(extra, 400)
		}
		if !reflect.DeepEqual(before, changeSelf(t, h)) {
			t.Fatal("mixed expansion and withdrawal took effect before approval")
		}
		got := consoleDecode(t, approve(`"ports":[22,443],"routes":["10.1.1.0/24"]`, 200))
		want := before
		want.ConsoleGrant = new(*before.ConsoleGrant)
		want.Ports, want.Routes, want.ExitNode = []uint16{22, 443}, []string{"10.1.1.0/24"}, false
		if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(changeSelf(t, h), want) || !reflect.DeepEqual(poll(), want) {
			t.Fatal("partial approval, original device token and pickup disagree")
		}
		changePending(t, h, 0)
		consoleAPI(t, h, "deny", `{"id":"`+j.ID+`"}`, 409)
		submitConsoleChange(t, h, fields)
		consoleAPI(t, h, "set", `{"name":"pc","allow":"@own","ports":[22]}`, 200)
		if got := poll(); got.ConsoleGrant == nil || got.Allow != "@own" || !slices.Equal(got.Ports, []uint16{22}) || !reflect.DeepEqual(got, changeSelf(t, h)) {
			t.Fatal("repeated pickup returned a stale grant")
		}
		consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
		if got := poll(); got.Status != "expired" || got.ConsoleGrant != nil {
			t.Fatal("revoked grant still available")
		}
	})
}

func TestConsoleChangeDenyAndExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testChangeConsole(t)
		before := changeSelf(t, h)
		for _, status := range []string{"denied", "expired"} {
			j := submitConsoleChange(t, h, `"roles":["service"],"ports":[443]`)
			if status == "denied" {
				consoleAPI(t, h, "deny", `{"id":"`+j.ID+`"}`, 200)
			} else {
				time.Sleep(10 * time.Minute)
			}
			consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 409)
			got := consoleDecode(t, consoleCheck(t, h, consoleRequest("join/"+j.ID, "", consolePair), 200))
			if got.Status != status || got.ConsoleGrant != nil || !reflect.DeepEqual(before, changeSelf(t, h)) {
				t.Fatalf("expected %s without device changes", status)
			}
			changePending(t, h, 0)
		}
	})
}

type changeRequestBody struct {
	io.ReadCloser
	beforeRead func()
}

func (b *changeRequestBody) Read(p []byte) (int, error) {
	if b.beforeRead != nil {
		b.beforeRead()
		b.beforeRead = nil
	}
	return b.ReadCloser.Read(p)
}

func TestConsoleChangeGeneration(t *testing.T) {
	h := testChangeConsole(t)
	for _, ports := range []string{"[22]", "[22,443]"} {
		r := changeRequest(`"roles":["service"],"ports":` + ports)
		// Commit an admin edit between Basic authentication and submission.
		r.Body = &changeRequestBody{r.Body, func() {
			consoleAPI(t, h, "set", `{"name":"pc","allow":"@own"}`, 200)
		}}
		consoleCheck(t, h, r, 409)
		if got := changeSelf(t, h); got.Allow != "@own" || !slices.Equal(got.Ports, []uint16{22, 80}) {
			t.Fatal("stale submission overwrote admin edit")
		}
		consoleAPI(t, h, "set", `{"name":"pc","allow":"gw"}`, 200)
	}
	changePending(t, h, 0)
	before := changeSelf(t, h)
	j := submitConsoleChange(t, h, `"roles":["service"],"ports":[22,443]`)
	consoleAPI(t, h, "set", `{"name":"pc","allow":"@own"}`, 200)
	if p := changePending(t, h, 1)[0]; !reflect.DeepEqual(p.Current, before.ConsoleGrant) {
		t.Fatal("pending original grant followed later edits")
	}
	// Restoring all visible values must not revive the previous generation.
	consoleAPI(t, h, "set", `{"name":"pc","allow":"gw"}`, 200)
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 409)
	if !reflect.DeepEqual(before, changeSelf(t, h)) {
		t.Fatal("stale approval replaced device")
	}
	j = submitConsoleChange(t, h, `"roles":["service"],"ports":[443]`)
	other := submitConsoleChange(t, h, `"roles":["service"],"ports":[8080]`)
	consoleAPI(t, h, "revoke", `{"name":"pc"}`, 200)
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 409)
	consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
	consoleAPI(t, h, "approve", consoleApproval(other.ID, "pc"), 409)
	if !slices.Equal(changeSelf(t, h).Ports, []uint16{22, 80}) {
		t.Fatal("stale change applied to replacement with same name and token")
	}
}

func TestConsoleChangeRouteConflict(t *testing.T) {
	h := testChangeConsole(t)
	before := changeSelf(t, h)
	// The proposed prefix covers pc's own route and a later grant to lan.
	j := submitConsoleChange(t, h, `"roles":["service"],"routes":["10.1.0.0/23"]`)
	id := consoleRouteJoin(t, h, `"roles":["service"],"routes":["10.1.1.0/25"]`, 200)
	consoleAPI(t, h, "approve", consoleApproval(id, "lan"), 200)
	body := consoleApproval(j.ID, "pc")
	consoleAPI(t, h, "approve", body, 409)
	if !reflect.DeepEqual(before, changeSelf(t, h)) || changePending(t, h, 1)[0].ID != j.ID {
		t.Fatal("route conflict modified device or consumed request")
	}
	consoleAPI(t, h, "approve", `{"routes":["10.1.0.128/25"],`+body[1:], 200)
	if got := changeSelf(t, h); !slices.Equal(got.Routes, []string{"10.1.0.128/25"}) || got.ExitPort != 8888 {
		t.Fatal("narrowed retry did not replace the device route")
	}
}

func TestConsoleChangeGatewayWithdrawal(t *testing.T) {
	h := testChangeConsole(t)
	before := changeSelf(t, h)
	j := submitConsoleChange(t, h, `"roles":["service"],"ports":[443]`)
	r := changeRequest(`"roles":["service"],"ports":[443],"routes":["10.2.0.0/24"]`)
	r.SetBasicAuth("gw.liner", changeGatewayToken)
	gw := consoleDecode(t, consoleCheck(t, h, r, 200))
	if gw.Status != "approved" || gw.ConsoleGrant == nil || gw.Name != "gw" || gw.ExitNode || gw.ExitPort != 8123 {
		t.Fatal("gateway withdrawal failed")
	}
	if p := changePending(t, h, 1)[0]; !reflect.DeepEqual(p.Current, before.ConsoleGrant) {
		t.Fatal("gateway withdrawal changed pending device snapshot")
	}
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 409)
	before.Exit = ""
	if !reflect.DeepEqual(changeSelf(t, h), before) {
		t.Fatal("gateway withdrawal should only clear the selected exit on pc")
	}
}

func TestConsoleChangeFirstExitPort(t *testing.T) {
	h := testConsole(t, nil)
	consoleAPI(t, h, "approve", consoleApproval(consoleSubmit(t, h), "pc"), 200)
	const fields = `"roles":["service"],"ports":[22,80],"exit_node":true`
	consoleCheck(t, h, changeRequest(`"roles":["service"],"exit_node":true,"exit_port":80`), 400)
	j := submitConsoleChange(t, h, fields+`,"exit_port":9000`)
	if p := changePending(t, h, 1)[0]; p.ExitPort != 9000 || p.Current == nil || p.Current.ExitPort != 0 {
		t.Fatal("first exit request confused requested and granted ports")
	}
	body := consoleApproval(j.ID, "pc")
	consoleAPI(t, h, "approve", `{"roles":["service","access"],"id":"`+j.ID+`","name":"pc"}`, 400)
	consoleAPI(t, h, "approve", `{"exit_node":false,`+body[1:], 200)
	if got := changeSelf(t, h); got.ExitPort != 0 || got.ExitNode {
		t.Fatal("unapproved exit fixed the port")
	}
	j = submitConsoleChange(t, h, fields)
	if changePending(t, h, 1)[0].ExitPort != 3128 {
		t.Fatal("missing default exit port")
	}
	consoleAPI(t, h, "approve", consoleApproval(j.ID, "pc"), 200)
	if got := pollKeyGrant(t, h, j.ID); !got.ExitNode || got.ExitPort != 3128 {
		t.Fatal("first approved exit did not fix the default port")
	}
	consoleCheck(t, h, changeRequest(fields+`,"exit_port":9000`), 400)
	if got := directConsoleChange(t, h, `"roles":["service"],"ports":[22,80]`); got.ExitNode || got.ExitPort != 3128 {
		t.Fatal("exit withdrawal released the fixed port")
	}
}
