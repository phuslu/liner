package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const ctlPollPending = `{"result":{"status":"pending","id":"aaaaaaaaaaaaaaaaaaaaaaaaaa","code":"AAAAAAAA"}}`

func TestCtlPollRetry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var stderr strings.Builder
		start := time.Now()
		step := 0
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			step++
			w := httptest.NewRecorder()
			switch step {
			case 1:
				io.WriteString(w, ctlPollPending)
			case 2:
				return nil, io.ErrUnexpectedEOF
			case 3:
				w.WriteHeader(503)
			case 4:
				io.WriteString(w, `{"result":{"status":"pending"}}`)
			case 5, 6:
				w.WriteHeader(425)
			case 7:
				w.Header().Set("Retry-After", "4")
				w.WriteHeader(429)
			case 8:
				w.WriteHeader(429)
				io.WriteString(w, `{"error":{"retry_after":3}}`)
			case 9:
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(429)
			case 10:
				w.Header().Set("Retry-After", time.Now().UTC().Add(6*time.Second).Format(http.TimeFormat))
				w.WriteHeader(429)
			case 11:
				io.WriteString(w, `{"result":{"status":"approved"}}`)
			default:
				t.Fatal("extra request")
			}
			return w.Result(), nil
		})}
		c := ctlRun{client: client, server: "https://example.com", stderr: &stderr}
		j, e := c.enroll(consoleJoinRequest{}, "pairing", "", "")
		if e != nil || j.Status != "approved" || time.Since(start) != 25*time.Second {
			t.Fatalf("after %v: status=%s error=%+v", time.Since(start), j.Status, e)
		}
		log := stderr.String()
		for _, s := range []string{"poll failure 1: HTTPS", "poll failure 2: unexpected HTTP status 503", "poll failure 1: 425", "poll failure 4: 429"} {
			if !strings.Contains(log, s) {
				t.Errorf("missing %q in %s", s, log)
			}
		}
		if strings.Count(log, "poll failure") != 7 || strings.Count(log, "425") != 1 {
			t.Errorf("wrong failure count: %s", log)
		}
	})
}

func TestCtlPollTerminal(t *testing.T) {
	for _, tc := range []struct{ post, status, exit int }{
		{425, 0, 1}, {429, 0, 6}, {503, 0, 1},
		{200, 400, 2}, {200, 401, 5}, {200, 403, 5}, {200, 404, 3}, {200, 200, 1},
	} {
		calls := 0
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			w := httptest.NewRecorder()
			switch {
			case calls == 1:
				w.WriteHeader(tc.post)
				io.WriteString(w, ctlPollPending)
			case calls == 2 && tc.post == 200:
				w.WriteHeader(tc.status)
				io.WriteString(w, "invalid")
			default:
				t.Fatalf("unexpected retry: %+v", tc)
			}
			return w.Result(), nil
		})}
		c := ctlRun{client: client, server: "https://example.com", stderr: io.Discard, pollInterval: time.Millisecond}
		if _, e := c.enroll(consoleJoinRequest{}, "pairing", "", ""); e == nil || e.exit != tc.exit {
			t.Errorf("%+v: error=%+v", tc, e)
		}
	}
}

func TestCtlPollTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var polls int
		client := &http.Client{Transport: relayNodeTransport(func(req *http.Request) (*http.Response, error) {
			w := httptest.NewRecorder()
			if req.Method == "POST" {
				io.WriteString(w, ctlPollPending)
			} else {
				polls++
				w.Header().Set("Retry-After", "99999999999")
				w.WriteHeader(429)
			}
			return w.Result(), nil
		})}
		c := ctlRun{client: client, server: "https://example.com", stderr: io.Discard}
		start := time.Now()
		_, e := c.enroll(consoleJoinRequest{}, "pairing", "", "")
		if e == nil || e.exit != 8 || !strings.Contains(e.Message, "429") || time.Since(start) != 10*time.Minute || polls != 1 {
			t.Fatalf("after %v, polls=%d error=%+v", time.Since(start), polls, e)
		}
	})
}

func TestCtlPollJoinKey(t *testing.T) {
	key := "lj_" + strings.Repeat("a", 52)
	path := filepath.Join(t.TempDir(), "gw.key")
	writeNetFile(t, path, key)
	var posts, polls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "POST" {
			posts.Add(1)
			io.WriteString(w, `{"result":{"status":"approved","id":"aaaaaaaaaaaaaaaaaaaaaaaaaa"}}`)
			return
		}
		if r.Header.Get("X-Liner-Join-Key") != "" || consoleBearer(r) == "" {
			t.Error("wrong poll credentials")
		}
		if polls.Add(1) == 1 {
			w.WriteHeader(502)
			return
		}
		json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{ctlRouteResult(ConsoleGrant{Roles: []string{"access"}})})
	}))
	defer srv.Close()
	o := runCtl(srv, time.Second, "join", srv.URL, path+".yaml", "--role=access", "--key-file", path, "--json")
	o.check(t, 0, key)
	if !json.Valid([]byte(o.out)) || posts.Load() != 1 || polls.Load() != 2 || !strings.Contains(o.err, "502") {
		t.Fatalf("posts=%d polls=%d stderr=%s", posts.Load(), polls.Load(), o.err)
	}
}
