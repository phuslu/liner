package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/phuslu/log"
)

func testAdvertiseConsole(t *testing.T) *HTTPWebConsoleHandler {
	t.Helper()
	cfg := newNetConfig(t)
	writeNetFile(t, cfg.Https[0].Web[0].Console.DeviceTable, netRelayRows())
	return testConsole(t, cfg)
}

func testOnlineRelay(t *testing.T, s *netState, name, session string) *netRegistration {
	t.Helper()
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName[name]]
	r := netTestOnline(t, s, d, d.relayPort)
	s.mu.Lock()
	r.relaySession = session
	s.mu.Unlock()
	return r
}

func advertiseRequest(name, body string) *http.Request {
	req := consoleRequest("advertise", body, "")
	req.SetBasicAuth(name+".liner", netTestToken)
	return req
}

func advertiseBody(seq int, routes ...string) string {
	return fmt.Sprintf(`{"session":"%s","seq":%d,"routes":[%s]}`, testRelaySession, seq, strings.Join(routes, ","))
}

const testDBRoute = `{"name":"db","hops":1,"path":["child.example"]}`

func TestConsoleAdvertise(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		body := advertiseBody(2, testDBRoute)
		req := advertiseRequest("nas", body)
		req.TLS.HandshakeComplete = false
		consoleCheck(t, h, req, 425)
		consoleCheck(t, h, consoleRequest("advertise", body, consoleAdminToken), 401)
		req = advertiseRequest("nas", body)
		req.SetBasicAuth("nas.liner", consoleDisabled)
		consoleCheck(t, h, req, 401)
		req = advertiseRequest("nas", body)
		req.Header.Add("Authorization", req.Header.Get("Authorization"))
		consoleCheck(t, h, req, 401)
		req = advertiseRequest("nas", body)
		req.Header.Set("Origin", "https://elsewhere.example")
		consoleCheck(t, h, req, 403)
		consoleCheck(t, h, advertiseRequest("nas", body), 409)
		testOnlineRelay(t, h.State, "nas", testRelaySession)
		consoleCheck(t, h, advertiseRequest("nas", strings.Replace(body, testRelaySession, strings.Repeat("b", 32), 1)), 409)
		time.Sleep(time.Second)
		if got := consoleCheck(t, h, advertiseRequest("nas", body), 204); got != "" {
			t.Fatal(got)
		}
		for _, seq := range []int{2, 1} {
			consoleCheck(t, h, advertiseRequest("nas", advertiseBody(seq)), 409)
		}
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(3)), 429)
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(3)), 204)
		consoleAPI(t, h, "set", `{"name":"nas","relay":""}`, 200)
		consoleCheck(t, h, advertiseRequest("nas", body), 403)
	})
}

func TestConsoleAdvertiseValidation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		testOnlineRelay(t, h.State, "nas", testRelaySession)
		check := func(body string, status int) { t.Helper(); consoleCheck(t, h, advertiseRequest("nas", body), status) }
		check(advertiseBody(1, testDBRoute), 204)
		prev := h.State.learned.Load()
		time.Sleep(time.Second)
		empty := advertiseBody(2)
		for _, body := range []string{
			empty + "{}", empty[:len(empty)-1] + `,"extra":true}`, strings.Replace(empty, `"routes":[]`, `"routes":null`, 1), strings.Replace(empty, `,"routes":[]`, "", 1),
			strings.Replace(empty, `"seq":2`, `"seq":1.1`, 1), advertiseBody(2, testDBRoute, testDBRoute),
			advertiseBody(2, `{"name":"db","hops":1,"path":["net.example.com"]}`, testDBRoute),
		} {
			check(body, 400)
		}
		for _, bad := range []string{
			`{"name":"db.liner","hops":1,"path":["a"]}`, `{"name":"relay","hops":1,"path":["a"]}`,
			`{"name":"db","hops":0,"path":[]}`, `{"name":"db","hops":2,"path":["a"]}`,
			`{"name":"db","hops":9,"path":["a","b","c","d","e","f","g","h","i"]}`,
			`{"name":"db","hops":3,"path":["a","b","a"]}`, `{"name":"db","hops":1,"path":["a"],"other":1}`,
			`{"name":"db","hops":2,"path":["net.example.com","*"]}`,
		} {
			check(advertiseBody(2, strings.Replace(testDBRoute, "db", "cache", 1), bad), 400)
		}
		for _, bad := range []string{"", "*.example", "127.0.0.1", "a..b", "foo.bar.", "A.com", "a:80", "a-b.-example", strings.Repeat("a", 64), strings.Repeat("foo.", 64) + "example"} {
			check(advertiseBody(2, strings.Replace(testDBRoute, "child.example", bad, 1)), 400)
		}
		padded := empty + strings.Repeat(" ", 64<<10-len(empty))
		req := advertiseRequest("nas", padded+" ")
		req.ContentLength = -1
		consoleCheck(t, h, req, 413)
		check(strings.Repeat("!", 64<<10+1), 413)
		check(advertiseBody(2, strings.Repeat("{},", 1024)+"{}"), 413)
		if h.State.learned.Load() != prev {
			t.Fatal("invalid batch replaced routes")
		}
		time.Sleep(time.Second)
		check(padded, 204)
	})
}

func TestNetAdvertiseReplace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		testOnlineRelay(t, s, "box", testRelaySession)
		const deep = `{"name":"deep","hops":8,"path":["a","b","c","d","e","f","g","h"]}`
		const loop = `{"name":"loop","hops":3,"path":["a","net.example.com","h"]}`
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(1, deep, loop)), 204)
		before := *s.learned.Load()
		if len(before) != 1 || before["deep"].nextHop != "box" || strings.Join(before["deep"].path, ",") != "a,b,c,d,e,f,g,h" {
			t.Fatal(before)
		}
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(2, strings.Replace(testDBRoute, "db", "other", 1))), 204)
		if got := *s.learned.Load(); len(got) != 1 || got["other"].nextHop != "box" || len(before["deep"].path) != 8 {
			t.Fatal(got)
		}
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(3)), 204)
		if len(*s.learned.Load()) != 0 {
			t.Fatal("empty advertisement did not withdraw all routes")
		}
	})
}

func TestNetAdvertiseGrants(t *testing.T) {
	for _, order := range [][]string{{"nas", "box"}, {"box", "nas"}} {
		t.Run(order[0]+"-first", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := testAdvertiseConsole(t)
				s := h.State
				check := func(want map[string]string) {
					t.Helper()
					got := *s.learned.Load()
					if len(got) != len(want) {
						t.Fatalf("got %v want %v", got, want)
					}
					for name, hop := range want {
						if got[name].nextHop != hop {
							t.Fatalf("got %v want %v", got, want)
						}
					}
				}
				const local = `{"name":"desk","hops":1,"path":["branch.example"]}`
				const other = `{"name":"other","hops":1,"path":["branch.example"]}`
				for i, via := range order {
					testOnlineRelay(t, s, via, testRelaySession)
					consoleCheck(t, h, advertiseRequest(via, advertiseBody(1, testDBRoute, other, local)), 204)
					if i == 0 {
						if via == "box" {
							check(map[string]string{"other": "box", "desk": "box"})
						} else {
							check(map[string]string{"db": "nas"})
						}
					}
				}
				check(map[string]string{"db": "nas", "other": "box", "desk": "box"})
				// No fresh advertisement: tightening and widening must use the original batch.
				consoleAPI(t, h, "set", `{"name":"nas","relay":"other|desk"}`, 200)
				check(map[string]string{"db": "box", "other": "nas", "desk": "nas"})
				rows := strings.Replace(netRelayRows(), "db|cache", "other|desk", 1)
				const desk = "desk," + testNetDigest + ",default,240.128.0.10,0,1,,,,0,,,,\n"
				netTestPublish(t, s, rows+desk)
				check(map[string]string{"db": "box", "other": "nas"})
				netTestPublish(t, s, rows+strings.NewReplacer("desk,", "laptop,", "240.128.0.10", "240.128.0.11").Replace(desk))
				check(map[string]string{"db": "box", "other": "nas", "desk": "nas"})
				netTestPublish(t, s, rows+desk)
				consoleAPI(t, h, "set", `{"name":"nas","relay":""}`, 200)
				check(map[string]string{"db": "box", "other": "box"})
				consoleAPI(t, h, "revoke", `{"name":"desk"}`, 200)
				check(map[string]string{"db": "box", "other": "box", "desk": "box"})
				consoleAPI(t, h, "revoke", `{"name":"box"}`, 200)
				check(nil)
			})
		})
	}
}

func TestNetAdvertiseLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		r := testOnlineRelay(t, s, "nas", testRelaySession)
		send := func(seq int, session string, status int) {
			t.Helper()
			consoleCheck(t, h, advertiseRequest("nas", strings.Replace(advertiseBody(seq, testDBRoute), testRelaySession, session, 1)), status)
		}
		check := func(want string) {
			t.Helper()
			if got := (*s.learned.Load())["db"].nextHop; got != want {
				t.Fatalf("next hop %q want %q", got, want)
			}
		}
		send(5, testRelaySession, 204)
		time.Sleep(89 * time.Second)
		send(6, testRelaySession, 204)
		time.Sleep(time.Second)
		s.expireRelay(r) // Callback already dispatched before refresh.
		check("nas")
		time.Sleep(88 * time.Second)
		check("nas")
		send(6, testRelaySession, 409)
		time.Sleep(time.Second)
		synctest.Wait()
		check("")
		send(6, testRelaySession, 409)
		time.Sleep(time.Second)
		send(7, testRelaySession, 204)
		check("nas")
		session := strings.Repeat("c", 32)
		next := testOnlineRelay(t, s, "nas", session)
		check("")
		send(8, testRelaySession, 409)
		send(1, session, 429)
		time.Sleep(time.Second)
		send(1, session, 204)
		s.wait(r, nil, nil, time.Minute)
		s.expireRelay(r)
		check("nas")
		done := make(chan struct{})
		close(done)
		s.wait(next, done, nil, time.Minute)
		check("")
		send(2, session, 409)
		s.mu.Lock()
		defer s.mu.Unlock()
		if r.relayTimer != nil || next.relayTimer != nil || next.relayRoutes != nil {
			t.Fatal("detached registration retained advertisement")
		}
	})
}

func fullAdvertiseTable(t *testing.T) *HTTPWebConsoleHandler {
	t.Helper()
	h := testAdvertiseConsole(t)
	s := h.State
	var rows strings.Builder
	rows.WriteString(netRelayRows())
	batches := make(map[string]string)
	for i := range 8 {
		via := fmt.Sprintf("gate%d", i)
		var names, routes []string
		for j := range 1024 {
			name := fmt.Sprintf("n%d-%d", i, j)
			names = append(names, name)
			routes = append(routes, fmt.Sprintf(`{"name":%q,"hops":1,"path":["a"]}`, name))
		}
		fmt.Fprintf(&rows, "%s,%s,home,240.1.0.%d,1,0,,,,0,,,%s,\n", via, consoleDigest(netTestToken), 20+i, strings.Join(names, "|"))
		batches[via] = advertiseBody(1, routes...)
	}
	netTestPublish(t, s, rows.String())
	for via, body := range batches {
		testOnlineRelay(t, s, via, testRelaySession)
		consoleCheck(t, h, advertiseRequest(via, body), 204)
	}
	return h
}

func TestNetAdvertiseLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var logs bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = prev }()
		h := fullAdvertiseTable(t)
		s := h.State
		r := testOnlineRelay(t, s, "box", testRelaySession)
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(1, testDBRoute)), 204) // shadowed by explicit grant
		before := s.learned.Load()
		if len(*before) != 8192 {
			t.Fatal(len(*before))
		}
		time.Sleep(time.Second)
		body := advertiseBody(2, strings.Replace(testDBRoute, "db", "extra", 1))
		consoleCheck(t, h, advertiseRequest("box", body), 429)
		s.mu.Lock()
		unchanged := r.relaySeq == 1 && len(r.relayRoutes) == 1 && r.relayRoutes[0].Name == "db"
		s.mu.Unlock()
		if s.learned.Load() != before || !unchanged || !strings.Contains(logs.String(), "net learned name limit exceeded") {
			t.Fatal("global limit changed state or missed warning")
		}
		consoleCheck(t, h, advertiseRequest("gate0", advertiseBody(2)), 204)
		consoleCheck(t, h, advertiseRequest("box", body), 429)
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("box", body), 204)
		if got := *s.learned.Load(); len(got) != 7169 || got["extra"].nextHop != "box" {
			t.Fatal("retry failed")
		}
	})
}

func TestNetAdvertiseLogs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		testOnlineRelay(t, s, "box", testRelaySession)
		var logs bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.InfoLevel, Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = prev }()
		const pc = `{"name":"pc","hops":2,"path":["edge.example","branch.example"]}`
		for seq := 1; seq <= 2; seq++ {
			consoleCheck(t, h, advertiseRequest("box", advertiseBody(seq, testDBRoute, pc)), 204)
			consoleCheck(t, h, advertiseRequest("box", advertiseBody(seq+1)), 429)
			time.Sleep(time.Second)
		}
		consoleCheck(t, h, advertiseRequest("box", strings.Repeat(" ", 65537)), 413)
		text := logs.String()
		for _, part := range []string{`"name":"pc"`, `"next_hop":"box"`, `"hops":2`, `"path":["edge.example","branch.example"]`, `"reason":"advertise"`, `"level":"warn"`, `net relay name conflict`} {
			if !strings.Contains(text, part) {
				t.Errorf("missing log field %s", part)
			}
		}
		if strings.Count(text, "net relay name conflict") != 1 || strings.Count(text, "net route learned") != 1 {
			t.Fatal("unchanged advertisement repeated logs")
		}
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(3)), 204)
		time.Sleep(time.Second)
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(4, testDBRoute, pc)), 204)
		time.Sleep(90 * time.Second)
		synctest.Wait()
		text = logs.String()
		if strings.Count(text, "net relay name conflict") != 1 || strings.Count(text, "net route withdrawn") != 2 || !strings.Contains(text, `"reason":"expired"`) {
			t.Fatal("missing transition logs")
		}
		for _, secret := range []string{netTestToken, testRelaySession, consoleDigest(netTestToken), base64.StdEncoding.EncodeToString([]byte("box.liner:" + netTestToken))} {
			if strings.Contains(text, secret) {
				t.Fatal("credential in advertisement logs")
			}
		}
	})
}

func TestNetAdvertiseConcurrentRevoke(t *testing.T) {
	h := testAdvertiseConsole(t)
	s := h.State
	r := testOnlineRelay(t, s, "nas", testRelaySession)
	snap := s.snapshot.Load()
	d := snap.byAddr[snap.byName["nas"]]
	consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 3 {
		wg.Go(func() {
			<-start
			for i := range 32 {
				s.mu.Lock()
				if l := s.relayLimits[r.name]; l != nil {
					l.attempt = time.Now().Add(-time.Second)
				}
				s.mu.Unlock()
				w := serveConsole(h, advertiseRequest("nas", advertiseBody(2+i, testDBRoute)))
				switch w.Code {
				case 204, 401, 409, 429:
				default:
					t.Errorf("unexpected status %d", w.Code)
					return
				}
			}
		})
	}
	wg.Go(func() {
		<-start
		for range 1000 {
			for name, route := range *s.learned.Load() {
				if name != "db" || route.nextHop != "nas" || len(route.path) != 1 || route.path[0] != "child.example" {
					t.Error("inconsistent learned table")
					return
				}
			}
			runtime.Gosched()
		}
	})
	close(start)
	for i := range 4 {
		consoleAPI(t, h, "set", fmt.Sprintf(`{"name":"nas","relay":"db|x%d"}`, i), 200)
	}
	consoleAPI(t, h, "revoke", `{"name":"nas"}`, 200)
	wg.Wait()
	if len(*s.learned.Load()) != 0 || s.advertise(d, testRelaySession, 100, nil) != 401 {
		t.Fatal("revoked advertisement survived")
	}
}

func TestNetAdvertiseOverflowRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		prev := log.DefaultLogger
		log.DefaultLogger.Level = log.WarnLevel
		defer func() { log.DefaultLogger = prev }()
		h := fullAdvertiseTable(t)
		s := h.State
		r := testOnlineRelay(t, s, "box", testRelaySession)
		consoleAPI(t, h, "set", `{"name":"nas","relay":"aaa|zzz|zzzz"}`, 200)
		a := strings.Replace(testDBRoute, "db", "aaa", 1)
		z := strings.Replace(testDBRoute, "db", "zzz", 1)
		zz := strings.Replace(testDBRoute, "db", "zzzz", 1)
		send := func(seq, status int, routes ...string) {
			t.Helper()
			consoleCheck(t, h, advertiseRequest("box", advertiseBody(seq, routes...)), status)
		}
		send(1, 204, a, z, zz)
		consoleAPI(t, h, "set", `{"name":"nas","relay":""}`, 200)
		if got := *s.learned.Load(); len(got) != 8192 || got["aaa"].nextHop != "box" || got["zzz"].nextHop != "" {
			t.Fatal("overflow not truncated in name order")
		}
		time.Sleep(10 * time.Second)
		send(2, 204, a, z, zz)
		time.Sleep(time.Second)
		a = strings.Replace(a, "child.example", "updated.example", 1)
		send(3, 204, a, z, zz)
		if (*s.learned.Load())["aaa"].path[0] != "updated.example" {
			t.Fatal("path not refreshed")
		}
		time.Sleep(time.Second)
		send(4, 204, a, z)
		stillAtFour := func() bool {
			s.mu.Lock()
			defer s.mu.Unlock()
			return r.relaySeq == 4 && len(r.relayRoutes) == 2
		}
		if !stillAtFour() {
			t.Fatal("partial withdrawal not accepted")
		}
		time.Sleep(70 * time.Second)
		before := s.learned.Load()
		send(5, 429, a, z, zz)
		if before != s.learned.Load() || !stillAtFour() {
			t.Fatal("rejected growth changed snapshot")
		}
		time.Sleep(19 * time.Second)
		synctest.Wait()
		if (*s.learned.Load())["aaa"].nextHop != "box" {
			t.Fatal("refresh failed to renew")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(*s.learned.Load()) != 0 {
			t.Fatal("rejected growth prolonged expiry")
		}
	})
}

func TestNetAdvertiseAttemptWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		testOnlineRelay(t, h.State, "nas", testRelaySession)
		send := func(seq, status int) {
			t.Helper()
			consoleCheck(t, h, advertiseRequest("nas", advertiseBody(seq, testDBRoute)), status)
		}
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute, testDBRoute)), 400)
		send(1, 429)
		time.Sleep(time.Second)
		send(1, 204)
		before := h.State.learned.Load()
		for range 3 {
			time.Sleep(250 * time.Millisecond)
			send(2, 429)
		}
		if h.State.learned.Load() != before {
			t.Fatal("limited retries rebuilt the table")
		}
		time.Sleep(250 * time.Millisecond)
		send(2, 204)
		before = h.State.learned.Load()
		time.Sleep(time.Second)
		send(2, 409)
		consoleCheck(t, h, advertiseRequest("nas", strings.Replace(advertiseBody(3), testRelaySession, strings.Repeat("c", 32), 1)), 409)
		if h.State.learned.Load() != before {
			t.Fatal("stale retries rebuilt the table")
		}
		send(3, 204)
		time.Sleep(89 * time.Second)
		send(3, 409)
		time.Sleep(time.Second)
		synctest.Wait()
		if len(*h.State.learned.Load()) != 0 {
			t.Fatal("attempt changed expiry")
		}
	})
}

func TestNetAdvertiseRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		testOnlineRelay(t, s, "nas", testRelaySession)
		snap := s.snapshot.Load()
		d := snap.byAddr[snap.byName["nas"]]
		consoleAPI(t, h, "set", `{"name":"nas","relay":"cache"}`, 200)
		if status := s.advertise(d, testRelaySession, 1, []netAdvertisedRoute{{Name: "db", Hops: 1, Path: []string{"a"}}}); status != 0 || len(*s.learned.Load()) != 0 {
			t.Errorf("same credentials, changed grant: %d", status)
		}
		consoleAPI(t, h, "set", `{"name":"nas","relay":""}`, 200)
		if status := s.advertise(d, testRelaySession, 2, nil); status != 403 {
			t.Errorf("withdrawn grant: %d", status)
		}
		netTestPublish(t, s, strings.Replace(netRelayRows(), consoleDigest(netTestToken), consoleDigest(consoleDisabled), 1))
		if status := s.advertise(d, testRelaySession, 2, nil); status != 401 {
			t.Errorf("rotated credentials: %d", status)
		}
	})
}

func TestConsoleAdvertiseEnvelope(t *testing.T) {
	h := testAdvertiseConsole(t)
	body := advertiseBody(1)
	for _, session := range []string{"", testRelaySession[:31], testRelaySession + "0", strings.ToUpper(testRelaySession), testRelaySession[:31] + "g"} {
		consoleCheck(t, h, advertiseRequest("nas", strings.Replace(body, testRelaySession, session, 1)), 400)
	}
	for _, seq := range []int{0, -1} {
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(seq)), 400)
	}
}

func TestNetAdvertiseFirstHandshake(t *testing.T) {
	h := testAdvertiseConsole(t)
	prev := h.State.learned.Load()
	for range 2 {
		testOnlineRelay(t, h.State, "nas", testRelaySession)
		if h.State.learned.Load() != prev {
			t.Fatal("rebuilt table without previous routes")
		}
	}
}

func TestNetAdvertiseWarningWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		testOnlineRelay(t, h.State, "nas", testRelaySession)
		var logs bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = prev }()
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1)), 204)
		for range 3 {
			consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1)), 409)
			consoleCheck(t, h, advertiseRequest("nas", advertiseBody(2)), 429)
			consoleCheck(t, h, advertiseRequest("nas", strings.Repeat(" ", 65537)), 413)
			consoleCheck(t, h, advertiseRequest("nas", advertiseBody(2, strings.Repeat("{},", 1024)+"{}")), 413)
		}
		consoleCheck(t, h, advertiseRequest("box", strings.Repeat(" ", 65537)), 413)
		time.Sleep(time.Minute)
		synctest.Wait()
		text := logs.String()
		if strings.Count(text, `"level":"warn"`) != 2 || !strings.Contains(text, `"count":12`) || !strings.Contains(text, `"count":1,`) || !strings.Contains(text, `"conflict":3`) ||
			!strings.Contains(text, `"rate_limited":3`) || !strings.Contains(text, `"too_large":3`) || !strings.Contains(text, `"too_many_routes":3`) {
			t.Fatalf("expected one warning per device with counts, got %d", strings.Count(text, `"level":"warn"`))
		}
	})
}

func TestNetAdvertiseLogThreshold(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		var logs bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.InfoLevel, Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = prev }()
		testOnlineRelay(t, h.State, "box", testRelaySession)
		var names, routes []string
		for i := range 33 {
			name := fmt.Sprintf("pc%d", i)
			names = append(names, name)
			routes = append(routes, strings.Replace(testDBRoute, "db", name, 1))
		}
		send := func(seq int, rr []string) {
			t.Helper()
			time.Sleep(time.Second)
			logs.Reset()
			consoleCheck(t, h, advertiseRequest("box", advertiseBody(seq, rr...)), 204)
		}
		send(1, routes[:16])
		send(2, routes[16:32])
		if strings.Count(logs.String(), `"level":"info"`) != 32 {
			t.Error("32 changes should be detailed")
		}
		send(3, routes[:17])
		// pc16 is shared; use two disjoint sets for a 33-change update.
		send(4, routes[17:])
		text := logs.String()
		if strings.Count(text, `"level":"info"`) != 1 || !strings.Contains(text, `"learned":16`) || !strings.Contains(text, `"withdrawn":17`) || !strings.Contains(text, `"reason":"advertise"`) {
			t.Error("missing 33-change summary")
		}
		send(5, nil)
		consoleAPI(t, h, "set", `{"name":"nas","relay":"`+strings.Join(names, "|")+`"}`, 200)
		send(6, routes)
		if strings.Count(logs.String(), `"level":"warn"`) != 1 || !strings.Contains(logs.String(), `"count":33`) {
			t.Error("missing conflict summary")
		}
		send(7, nil)
		send(8, routes)
		if strings.Contains(logs.String(), `"level":"warn"`) {
			t.Error("alternating conflict spam")
		}
	})
}

func TestNetAdvertiseDeferredConflict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		testOnlineRelay(t, h.State, "box", testRelaySession)
		var logs bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = prev }()
		cache := strings.Replace(testDBRoute, "db", "cache", 1)
		send := func(seq int, routes ...string) {
			t.Helper()
			logs.Reset()
			consoleCheck(t, h, advertiseRequest("box", advertiseBody(seq, routes...)), 204)
		}
		checkView := func(want ...consoleRelayConflict) {
			t.Helper()
			var view consoleLearnedRoutes
			raw := consoleAPI(t, h, "routes", "", 200)
			if err := json.Unmarshal([]byte(raw), &view); err != nil || !slices.Equal(view.Conflicts, want) {
				t.Fatalf("want conflicts %v, got %s", want, raw)
			}
		}
		dbConflict := consoleRelayConflict{"db", "box", "nas"}
		cacheConflict := consoleRelayConflict{"cache", "box", "nas"}
		send(1, testDBRoute)
		checkView(dbConflict)
		if !strings.Contains(logs.String(), `"name":"db"`) {
			t.Fatal("missing initial conflict")
		}
		time.Sleep(time.Second)
		send(2, testDBRoute, cache)
		checkView(cacheConflict, dbConflict)
		if logs.Len() != 0 {
			t.Fatal("reported a new conflict during cooldown")
		}
		time.Sleep(59 * time.Second)
		send(3, testDBRoute, cache)
		checkView(cacheConflict, dbConflict)
		if strings.Count(logs.String(), "net relay name conflict") != 1 || !strings.Contains(logs.String(), `"name":"cache"`) {
			t.Fatal("expected only the previously suppressed conflict")
		}
		time.Sleep(time.Minute)
		send(4, testDBRoute, cache)
		if logs.Len() != 0 {
			t.Fatal("repeated a reported conflict")
		}
		netTestPublish(t, h.State, netRelayRows()+"db,"+testNetDigest+",home,240.1.0.12,0,1,,,,0,,,,\n")
		checkView(cacheConflict, consoleRelayConflict{"db", "box", "local"})
		if strings.Count(logs.String(), "net relay name conflict") != 1 || !strings.Contains(logs.String(), `"owner":"local"`) {
			t.Fatal("expected a new warning after the owner changed")
		}
		logs.Reset()
		netTestPublish(t, h.State, netRelayRows())
		checkView(cacheConflict, dbConflict)
		if logs.Len() != 0 {
			t.Fatal("reported the owner change during cooldown")
		}
		time.Sleep(time.Minute)
		send(5, testDBRoute, cache)
		if strings.Count(logs.String(), "net relay name conflict") != 1 || !strings.Contains(logs.String(), `"name":"db"`) || !strings.Contains(logs.String(), `"owner":"nas"`) {
			t.Fatal("expected a deferred warning for db's new owner")
		}
	})
}

func TestNetAdvertiseConflictSummaryCooldown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testAdvertiseConsole(t)
		s := h.State
		var rows strings.Builder
		rows.WriteString(netRelayRows())
		var routes []string
		for i := range 33 {
			name := fmt.Sprintf("pc%d", i)
			fmt.Fprintf(&rows, "%s,%s,home,240.1.0.%d,0,1,,,,0,,,,\n", name, testNetDigest, 20+i)
			routes = append(routes, strings.Replace(testDBRoute, "db", name, 1))
		}
		// The explicit relay gets two local conflicts. The wildcard relay
		// independently crosses the summary threshold during its cooldown.
		for i, name := range []string{"db", "cache"} {
			fmt.Fprintf(&rows, "%s,%s,home,240.1.0.%d,0,1,,,,0,,,,\n", name, testNetDigest, 60+i)
		}
		netTestPublish(t, s, rows.String())
		testOnlineRelay(t, s, "nas", testRelaySession)
		testOnlineRelay(t, s, "box", testRelaySession)
		var logs bytes.Buffer
		prev := log.DefaultLogger
		log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &logs}}
		defer func() { log.DefaultLogger = prev }()
		cache := strings.Replace(testDBRoute, "db", "cache", 1)
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(1, testDBRoute)), 204)
		time.Sleep(30 * time.Second)
		logs.Reset()
		consoleCheck(t, h, advertiseRequest("nas", advertiseBody(2, testDBRoute, cache)), 204)
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(1, routes...)), 204)
		if strings.Count(logs.String(), `"level":"warn"`) != 1 || !strings.Contains(logs.String(), `"count":33`) {
			t.Fatal("summary included muted conflicts")
		}
		time.Sleep(30 * time.Second)
		logs.Reset()
		consoleCheck(t, h, advertiseRequest("box", advertiseBody(2, routes...)), 204)
		if strings.Count(logs.String(), `"level":"warn"`) != 1 || !strings.Contains(logs.String(), `"name":"cache"`) {
			t.Fatal("summary delayed the other relay's warning")
		}
	})
}
