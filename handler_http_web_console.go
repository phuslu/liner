package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/base32"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/phuslu/log"
	"go4.org/netipx"
)

//go:embed console.html
var consoleHTML string

type consoleJoinRequest struct {
	Host          string   `json:"host"`
	Name          string   `json:"name,omitempty"`
	Group         string   `json:"group,omitempty"`
	Address       string   `json:"address,omitempty"`
	Roles         []string `json:"roles"`
	Ports         []uint16 `json:"ports"`
	Routes        []string `json:"routes,omitempty"`
	ExitNode      bool     `json:"exit_node,omitempty"`
	ExitPort      uint16   `json:"exit_port,omitempty"`
	TokenSHA256   string   `json:"token_sha256,omitempty"`
	PairingSHA256 string   `json:"pairing_sha256"`
}

type consoleKeyRequest struct {
	Name     string   `json:"name"`
	Group    string   `json:"group,omitempty"`
	Address  string   `json:"address,omitempty"`
	Roles    []string `json:"roles"`
	Ports    []uint16 `json:"ports"`
	Routes   []string `json:"routes,omitempty"`
	ExitNode bool     `json:"exit_node,omitempty"`
	ExitPort uint16   `json:"exit_port,omitempty"`
	Allow    *string  `json:"allow,omitempty"`
	TTL      string   `json:"ttl,omitempty"`
}

type consoleKeyInfo struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Group    string    `json:"group"`
	Address  string    `json:"address"`
	Roles    []string  `json:"roles"`
	Ports    []uint16  `json:"ports"`
	Routes   []string  `json:"routes"`
	ExitNode bool      `json:"exit_node"`
	ExitPort uint16    `json:"exit_port"`
	Allow    string    `json:"allow"`
	Expires  time.Time `json:"expires"`
	Used     bool      `json:"used"`
	Revoked  bool      `json:"revoked"`
}

type consoleKeyResult struct {
	consoleKeyInfo
	Key string `json:"key"`
}

type consoleApproveRequest struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Group    string    `json:"group,omitempty"`
	Address  string    `json:"address,omitempty"`
	Roles    []string  `json:"roles"`
	Ports    *[]uint16 `json:"ports,omitempty"`
	Routes   *[]string `json:"routes,omitempty"`
	ExitNode *bool     `json:"exit_node,omitempty"`
	ExitPort *uint16   `json:"exit_port,omitempty"`
	Allow    *string   `json:"allow,omitempty"`
}

type consoleSetRequest struct {
	Name     string    `json:"name"`
	Group    *string   `json:"group,omitempty"`
	Address  *string   `json:"address,omitempty"`
	Ports    *[]uint16 `json:"ports,omitempty"`
	Routes   *[]string `json:"routes,omitempty"`
	ExitNode *bool     `json:"exit_node,omitempty"`
	Exit     *string   `json:"exit,omitempty"`
	Relay    *string   `json:"relay,omitempty"`
	Allow    *string   `json:"allow,omitempty"`
}

type consoleDenyRequest struct {
	ID string `json:"id"`
}

type consoleRevokeRequest struct {
	Name string `json:"name"`
}

type consoleResult[T any] struct {
	Result T `json:"result"`
}

type consoleList[T any] struct {
	Items   []T `json:"items"`
	Forcing int `json:"forcing,omitempty"`
}

type consoleName struct {
	Name    string     `json:"name"`
	Address netip.Addr `json:"address"`
}

type consoleNames struct {
	TTL   int           `json:"ttl"`
	Items []consoleName `json:"items"`
}

type consoleErrorResponse struct {
	Error struct {
		Code       string `json:"code"`
		Message    string `json:"message"`
		RetryAfter int    `json:"retry_after,omitempty"`
	} `json:"error"`
}

type consoleJoinResult struct {
	Status string `json:"status"`
	ID     string `json:"id,omitempty"`
	Code   string `json:"code,omitempty"`
	*ConsoleGrant
	Groups          []consoleSubnet `json:"groups,omitempty"`
	AvailableRoutes []string        `json:"available_routes,omitzero"`
	TunRoutes       []string        `json:"tun_routes,omitzero"`
}

type ConsoleGrant struct {
	Name     string   `json:"name"`
	Address  string   `json:"address"`
	Group    string   `json:"group"`
	Roles    []string `json:"roles"`
	Ports    []uint16 `json:"ports"`
	Allow    string   `json:"allow"`
	Routes   []string `json:"routes"`
	ExitNode bool     `json:"exit_node"`
	ExitPort uint16   `json:"exit_port"`
	Exit     string   `json:"exit"`
}

type consoleSubnet struct {
	Name   string `json:"name"`
	Subnet string `json:"subnet"`
	LAN    string `json:"lan,omitempty"`
}

func (g netGroup) consoleSubnet(name string) consoleSubnet {
	v := consoleSubnet{Name: name, Subnet: g.subnet.String()}
	if g.lan.IsValid() {
		v.LAN = g.lan.String()
	}
	return v
}

type consoleDevice struct {
	ConsoleGrant
	Relay     string `json:"relay"`
	RelayPort uint16 `json:"relay_port"`
	Online    bool   `json:"online"`
	LastAuth  string `json:"last_auth,omitempty"`
	RemoteIP  string `json:"remote_ip,omitempty"`
	Forcing   int    `json:"forcing"`
}

type consoleService struct {
	Name    string    `json:"name"`
	Address string    `json:"address"`
	Group   string    `json:"group"`
	Since   time.Time `json:"since"`
	Streams int64     `json:"streams"`
}

type consoleRoute struct {
	Name     string   `json:"name"`
	Routes   []string `json:"routes"`
	ExitNode bool     `json:"exit_node"`
	ExitPort uint16   `json:"exit_port"`
	Online   bool     `json:"online"`
}

type consoleLearnedRoute struct {
	Name    string   `json:"name"`
	NextHop string   `json:"next_hop"`
	Hops    int      `json:"hops"`
	Path    []string `json:"path"`
}

type consoleRelayConflict struct {
	Name    string `json:"name"`
	NextHop string `json:"next_hop"`
	Owner   string `json:"owner"`
}

type consoleLearnedRoutes struct {
	Learned   []consoleLearnedRoute  `json:"learned"`
	Conflicts []consoleRelayConflict `json:"conflicts"`
}

type consolePending struct {
	Type      string        `json:"type"`
	Current   *ConsoleGrant `json:"current,omitempty"`
	ID        string        `json:"id"`
	Code      string        `json:"code"`
	Host      string        `json:"host"`
	Name      string        `json:"name"`
	Address   string        `json:"address"`
	Roles     []string      `json:"roles"`
	Ports     []uint16      `json:"ports"`
	Routes    []string      `json:"routes"`
	ExitNode  bool          `json:"exit_node"`
	ExitPort  uint16        `json:"exit_port"`
	RemoteIP  netip.Addr    `json:"remote_ip"`
	Submitted time.Time     `json:"submitted"`
}

type consoleGroup struct {
	consoleSubnet
	Expose      bool     `json:"expose"`
	Capacity    int      `json:"capacity"`
	Used        int      `json:"used"`
	Utilization float64  `json:"utilization"`
	Conflicts   []string `json:"conflicts"`
}

type consoleJoin struct {
	consolePending
	generation           uint64
	routes               []netip.Prefix
	token, pairing       [sha256.Size]byte
	submission           [sha256.Size]byte
	status, approvedName string
}

type consoleKey struct {
	consoleKeyInfo
	digest  [sha256.Size]byte
	routes  []netip.Prefix
	aliases map[netip.Prefix]netip.Prefix
	address netip.Addr
	joinID  string
}

type HTTPWebConsoleHandler struct {
	Config     *HTTPConsoleConfig
	State      *netState
	ServerName string
	Transport  *http.Transport

	active atomic.Int32

	// State.writeMu protects joins, keys and their address reservations.
	joins         map[string]*consoleJoin
	nextJoinSweep time.Time
	keys          map[string]*consoleKey
	held          map[netip.Addr]*consoleKey

	limitMu            sync.Mutex // Never nested with State.writeMu or State.mu.
	submissions, polls []time.Time
	submitIP, pollIP   map[netip.Addr][]time.Time
	directDevice       map[string][]time.Time
	pollID             map[string]time.Time
	nextSweep          time.Time
	invalid            int
}

func (h *HTTPWebConsoleHandler) Load(context.Context) error {
	if h.Config.TinyAuth != "" {
		tr := h.Transport.Clone()
		tr.DialTLS = nil
		tr.DialTLSContext = nil
		tr.TLSClientConfig = &tls.Config{}
		if h.Transport.TLSClientConfig != nil {
			tr.TLSClientConfig.RootCAs = h.Transport.TLSClientConfig.RootCAs
		}
		h.Transport = tr
	}
	h.joins = make(map[string]*consoleJoin)
	h.keys = make(map[string]*consoleKey)
	h.held = make(map[netip.Addr]*consoleKey)
	h.submitIP = make(map[netip.Addr][]time.Time)
	h.pollIP = make(map[netip.Addr][]time.Time)
	h.pollID = make(map[string]time.Time)
	return nil
}

func consoleError(w http.ResponseWriter, status, retry int) {
	var resp consoleErrorResponse
	switch status {
	case 400:
		resp.Error.Code = "invalid"
	case 401:
		resp.Error.Code = "unauthorized"
	case 403:
		resp.Error.Code = "forbidden"
	case 404:
		resp.Error.Code = "not_found"
	case 409:
		resp.Error.Code = "conflict"
	case 413:
		resp.Error.Code = "too_large"
	case 425:
		resp.Error.Code = "too_early"
	case 429:
		resp.Error.Code = "rate_limited"
		resp.Error.RetryAfter = max(1, retry)
		w.Header().Set("Retry-After", strconv.Itoa(resp.Error.RetryAfter))
	default:
		resp.Error.Code = "internal"
	}
	resp.Error.Message = http.StatusText(status)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(resp)
}

func consoleBearer(req *http.Request) string {
	scheme, token, _ := strings.Cut(req.Header.Get("Authorization"), " ")
	if len(req.Header.Values("Authorization")) != 1 || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return token
}

func (h *HTTPWebConsoleHandler) admin(req *http.Request, page bool) (string, int) {
	var name, cookie string
	for _, c := range req.Cookies() {
		if strings.HasPrefix(c.Name, "tinyauth-session-") {
			if cookie != "" {
				return "", 403
			}
			cookie = c.Name + "=" + c.Value
		}
	}
	if req.Header.Values("Authorization") != nil {
		digest, ok := netTokenDigest(consoleBearer(req))
		if !ok {
			return "", 401
		}
		for user, a := range h.State.admins {
			if subtle.ConstantTimeCompare(digest[:], a.password[:]) == 1 {
				name = user
			}
		}
		if name == "" {
			return "", 401
		}
	}
	if page || cookie != "" {
		if cookie == "" || h.Config.TinyAuth == "" {
			return "", 401
		}
		ctx, cancel := context.WithTimeout(req.Context(), 10*time.Second)
		defer cancel()
		info, _, err := queryTinyAuth(ctx, h.Transport, h.Config.TinyAuth, cookie, 64<<10)
		if err != nil || info.Status != 200 || !info.Auth.Authenticated || info.Totp.Pending || info.Auth.Username == "" {
			return "", 401
		}
		if name != "" && name != info.Auth.Username {
			return "", 403
		}
		name = info.Auth.Username
	}
	if name == "" {
		return "", 401
	}
	if !h.State.admins[name].allowConsole {
		return "", 403
	}
	return name, 0
}

func (h *HTTPWebConsoleHandler) origin(req *http.Request) string {
	origin := "https://" + h.ServerName
	if ri, _ := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo); ri != nil {
		if port := ri.ServerAddr.Port(); port != 0 && port != 443 {
			origin += ":" + strconv.Itoa(int(port))
		}
	}
	return origin
}

func (h *HTTPWebConsoleHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := req.URL.Path
	page := path == "/console/" && req.Method == "GET"
	action, api := strings.CutPrefix(path, "/console/api/")
	id, poll := strings.CutPrefix(action, "join/")
	direct := action == "direct" && req.Method == "POST" && req.ProtoMajor == 3 && h.Config.directEnabled()
	switch {
	case page:
	case !api:
		consoleError(w, 404, 0)
		return
	case req.Method == "GET" && action == "names":
		if req.TLS == nil || !req.TLS.HandshakeComplete {
			consoleError(w, 425, 0)
			return
		}
		if len(req.Header.Values("Authorization")) != 1 {
			consoleError(w, 401, 0)
			return
		}
	case req.Method == "GET" && (poll && id != "" && !strings.Contains(id, "/") ||
		slices.Contains([]string{"self", "devices", "services", "routes", "pending", "groups", "keys"}, action)):
	case direct || req.Method == "POST" && slices.Contains([]string{"join", "approve", "deny", "revoke", "set", "keys", "keys/revoke", "advertise"}, action):
		if req.TLS == nil || !req.TLS.HandshakeComplete {
			consoleError(w, 425, 0)
			return
		}
		if req.Header.Values("Cookie") != nil || req.Header.Values("Origin") != nil || req.Header.Values("Sec-Fetch-Site") != nil {
			if len(req.Header.Values("Sec-Fetch-Site")) != 1 || req.Header.Get("Sec-Fetch-Site") != "same-origin" ||
				len(req.Header.Values("Origin")) != 1 || !strings.EqualFold(req.Header.Get("Origin"), h.origin(req)) {
				consoleError(w, 403, 0)
				return
			}
		}
	default:
		consoleError(w, 404, 0)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if direct {
		h.direct(w, req)
		return
	}
	deviceQuery := action == "self" || action == "names" || action == "advertise"
	if poll || action == "join" || deviceQuery {
		ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
		ip := ri.RemoteAddr.Addr()
		if deviceQuery {
			snap := h.State.snapshot.Load()
			d := snap.authenticate(&ri.AuthUserInfo, ip)
			if d == nil || action == "advertise" && len(req.Header.Values("Authorization")) != 1 {
				consoleError(w, 401, 0)
				return
			}
			if action == "advertise" {
				if status := h.advertise(w, req, d); status != 0 {
					consoleError(w, status, 0)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			if action == "self" {
				json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{h.approved(snap, d, req.URL.Query().Get("tun") == "1")})
				return
			}
			if !d.allowProxy {
				consoleError(w, 403, 0)
				return
			}
			json.NewEncoder(w).Encode(h.names(snap, d))
			return
		}
		if !poll {
			id = ""
		}
		h.anonymous(w, req, ip, id)
		return
	}
	user, status := h.admin(req, page)
	if page {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch {
		case h.Config.TinyAuth == "":
			io.WriteString(w, "Web console login is not configured. Use <code>liner ctl</code> instead.")
		case status == 401:
			back := h.origin(req) + req.URL.RequestURI()
			http.Redirect(w, req, "https://"+h.Config.TinyAuth+"/login?redirect_uri="+url.QueryEscape(back), http.StatusFound)
		case status != 0:
			http.Error(w, "Forbidden", status)
		default:
			io.WriteString(w, consoleHTML)
		}
		return
	}
	if status != 0 {
		consoleError(w, status, 0)
		return
	}
	if req.Method == "GET" {
		json.NewEncoder(w).Encode(h.view(action))
		return
	}
	req.Body = http.MaxBytesReader(w, req.Body, 64<<10)
	result, status := h.write(req, user, action)
	if status != 0 {
		consoleError(w, status, 0)
		return
	}
	json.NewEncoder(w).Encode(consoleResult[any]{result})
}

func decodeConsole(r io.Reader, dst any) error {
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	err := dec.Decode(new(any))
	if err == nil {
		return errors.New("extra JSON value")
	}
	if err == io.EOF {
		return nil
	}
	return err
}

func (h *HTTPWebConsoleHandler) direct(w http.ResponseWriter, req *http.Request) {
	ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
	var name, target, node string
	fail := func(status, retry int, reason string) {
		log.Warn().Xid("trace_id", ri.TraceID).Str("device", name).Str("target", target).Str("node", node).
			Int("status", status).Str("reason", reason).Msg("net direct failed")
		consoleError(w, status, retry)
	}
	if len(req.Header.Values("Authorization")) != 1 {
		fail(401, 0, "expected one authorization header")
		return
	}
	snap := h.State.snapshot.Load()
	d := snap.authenticate(&ri.AuthUserInfo, ri.RemoteAddr.Addr())
	if d == nil {
		fail(401, 0, "authentication failed")
		return
	}
	name = d.name
	if !d.allowProxy {
		fail(404, 0, "allow_proxy disabled")
		return
	}
	if retry := h.limit(ri.RemoteAddr.Addr(), "", name); retry != 0 {
		fail(429, retry, "rate limited")
		return
	}
	var in struct {
		Target string `json:"target"`
		netDirectPeer
	}
	if decodeConsole(http.MaxBytesReader(w, req.Body, netDirectMaxSize), &in) != nil || !in.valid() {
		fail(400, 0, "invalid request")
		return
	}
	r, node, status, reason := h.State.directTarget(snap, d, in.Target)
	if status != 400 {
		target = in.Target
	}
	if r == nil {
		fail(status, 0, reason)
		return
	}
	if ri.ConnOps == nil || ri.ConnOps.QuicConn == nil {
		fail(400, 0, "missing QUIC connection")
		return
	}
	in.candidates(AddrPortFromNetAddr(ri.ConnOps.QuicConn.RemoteAddr()))
	var out netDirectResult
	if r.relay {
		normalized, _ := normalizeNetName(target)
		out, status, reason = h.State.relayDirect(req.Context(), snap, d, r, netRelayDirectRequest{name, normalized, in.netDirectPeer}, 8)
	} else {
		out, status, reason = h.State.grantDirect(req.Context(), snap, r, d, netDirectGrant{Name: name, netDirectPeer: in.netDirectPeer})
	}
	if status != 200 {
		fail(status, 0, reason)
		return
	}
	log.Info().Xid("trace_id", ri.TraceID).Str("device", name).Str("target", target).Str("node", node).Msg("net direct granted")
	json.NewEncoder(w).Encode(out)
}

func (h *HTTPWebConsoleHandler) advertise(w http.ResponseWriter, req *http.Request, d *netDevice) int {
	if len(d.relay) == 0 {
		return 403
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 64<<10))
	if _, oversized := errors.AsType[*http.MaxBytesError](err); oversized {
		return h.State.rejectAdvertisement(d, "size")
	}
	var in struct {
		Session string               `json:"session"`
		Seq     int64                `json:"seq"`
		Routes  []netAdvertisedRoute `json:"routes"`
	}
	if err != nil || decodeConsole(bytes.NewReader(data), &in) != nil || in.Routes == nil ||
		!validNetRelaySession(in.Session) || in.Seq <= 0 {
		return 400
	}
	if len(in.Routes) > 1024 {
		return h.State.rejectAdvertisement(d, "routes")
	}
	seen := make(map[string]bool, len(in.Routes))
	for _, route := range in.Routes {
		if !validNetDeviceName(route.Name) || seen[route.Name] || len(route.Path) < 1 || len(route.Path) > 8 || route.Hops != len(route.Path) {
			return h.State.rejectAdvertisement(d, "invalid")
		}
		seen[route.Name] = true
		for i, node := range route.Path {
			if checkNetServerName(node) != nil || slices.Contains(route.Path[:i], node) {
				return h.State.rejectAdvertisement(d, "invalid")
			}
		}
	}
	// Reject malformed entries even if the path would be dropped as a loop.
	routes := slices.DeleteFunc(in.Routes, func(route netAdvertisedRoute) bool {
		return slices.Contains(route.Path, h.ServerName)
	})
	return h.State.advertise(d, in.Session, in.Seq, routes)
}

func consoleWindow(times []time.Time, now time.Time) []time.Time {
	for len(times) > 0 && now.Sub(times[0]) >= time.Minute {
		times = times[1:]
	}
	return times
}

func (h *HTTPWebConsoleHandler) limit(ip netip.Addr, id, device string) int {
	h.limitMu.Lock()
	defer h.limitMu.Unlock()
	now := time.Now()
	if !now.Before(h.nextSweep) {
		h.nextSweep = now.Add(time.Minute)
		expired := func(_ netip.Addr, times []time.Time) bool { return len(consoleWindow(times, now)) == 0 }
		maps.DeleteFunc(h.submitIP, expired)
		maps.DeleteFunc(h.pollIP, expired)
		maps.DeleteFunc(h.pollID, func(_ string, t time.Time) bool { return now.Sub(t) >= time.Second })
		maps.DeleteFunc(h.directDevice, func(_ string, times []time.Time) bool { return len(consoleWindow(times, now)) == 0 })
		if len(h.submitIP) == 0 {
			h.submitIP = make(map[netip.Addr][]time.Time)
		}
		if len(h.pollIP) == 0 {
			h.pollIP = make(map[netip.Addr][]time.Time)
		}
		if len(h.pollID) == 0 {
			h.pollID = make(map[string]time.Time)
		}
	}
	retry := func(t time.Time) int { return int(math.Ceil((time.Minute - now.Sub(t)).Seconds())) }
	if device != "" {
		// Allow simultaneous 30s renewals without sharing a NAT's join budget.
		if h.directDevice == nil {
			h.directDevice = make(map[string][]time.Time)
		}
		times := consoleWindow(h.directDevice[device], now)
		if len(times) >= 240 {
			return retry(times[0])
		}
		h.directDevice[device] = append(times, now)
		return 0
	}
	if id == "" {
		h.submissions = consoleWindow(h.submissions, now)
		if len(h.submissions) >= 60 {
			return retry(h.submissions[0])
		}
		times := consoleWindow(h.submitIP[ip], now)
		if len(times) >= 10 {
			return retry(times[0])
		}
		h.submitIP[ip] = append(times, now)
		h.submissions = append(h.submissions, now)
		return 0
	}
	h.polls = consoleWindow(h.polls, now)
	if len(h.polls) >= 600 {
		return retry(h.polls[0])
	}
	times := consoleWindow(h.pollIP[ip], now)
	if len(times) >= 120 {
		return retry(times[0])
	}
	h.pollIP[ip] = append(times, now)
	h.polls = append(h.polls, now)
	if len(id) == 26 {
		if now.Sub(h.pollID[id]) < time.Second {
			return 1
		}
		h.pollID[id] = now
	}
	return 0
}

func (j *consoleJoin) expired(now time.Time) bool {
	return now.Sub(j.Submitted) >= 10*time.Minute
}

// Called under State.writeMu.
func (h *HTTPWebConsoleHandler) sweepJoins(now time.Time) {
	if now.Before(h.nextJoinSweep) {
		return
	}
	h.nextJoinSweep = now.Add(time.Minute)
	maps.DeleteFunc(h.joins, func(_ string, j *consoleJoin) bool { return now.Sub(j.Submitted) >= 20*time.Minute })
	if len(h.joins) == 0 {
		h.joins = make(map[string]*consoleJoin)
	}
}

func (h *HTTPWebConsoleHandler) invalidPoll() {
	h.limitMu.Lock()
	defer h.limitMu.Unlock()
	h.invalid++
	if h.invalid == 1 {
		time.AfterFunc(time.Minute, func() {
			h.limitMu.Lock()
			n := h.invalid
			h.invalid = 0
			h.limitMu.Unlock()
			log.Warn().Int("count", n).Msg("invalid net join polls in last minute")
		})
	}
}

func (h *HTTPWebConsoleHandler) poll(id, key string, now time.Time, tun bool) (consoleJoinResult, int) {
	h.sweepJoins(now)
	j := h.joins[id]
	if j == nil || !checkNetPassword(key, j.pairing) {
		return consoleJoinResult{}, 404
	}
	if !j.expired(now) {
		if j.status != "approved" {
			return consoleJoinResult{Status: j.status}, 0
		}
		snap := h.State.snapshot.Load()
		d := snap.byAddr[snap.byName[j.approvedName]]
		if d != nil && subtle.ConstantTimeCompare(d.password[:], j.token[:]) == 1 {
			return h.approved(snap, d, tun), 0
		}
	}
	return consoleJoinResult{Status: "expired"}, 0
}

func (h *HTTPWebConsoleHandler) anonymous(w http.ResponseWriter, req *http.Request, ip netip.Addr, id string) {
	active := h.active.Add(1)
	defer h.active.Add(-1)
	if active > 32 {
		consoleError(w, 429, 1)
		return
	}
	if retry := h.limit(ip, id, ""); retry != 0 {
		consoleError(w, 429, retry)
		return
	}

	var device *netDevice
	if auth := req.Header.Values("Authorization"); id == "" && auth != nil {
		if len(auth) != 1 || req.Header.Values("X-Liner-Join-Key") != nil {
			consoleError(w, 400, 0)
			return
		}
		ri := req.Context().Value(HTTPRequestInfoContextKey).(*HTTPRequestInfo)
		device = h.State.snapshot.Load().authenticate(&ri.AuthUserInfo, ip)
		if device == nil {
			consoleError(w, 401, 0)
			return
		}
	}

	rc := http.NewResponseController(w)
	if rc.SetReadDeadline(time.Now().Add(10*time.Second)) == nil {
		defer rc.SetReadDeadline(time.Time{})
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 8192))
	if _, oversized := errors.AsType[*http.MaxBytesError](err); oversized && id == "" {
		consoleError(w, 429, 1)
		return
	}
	if err != nil || id != "" && len(data) != 0 {
		consoleError(w, 400, 0)
		return
	}

	var result consoleJoinResult
	var status int
	tun := req.URL.Query().Get("tun") == "1"
	if id != "" {
		h.State.writeMu.Lock()
		result, status = h.poll(id, consoleBearer(req), time.Now(), tun)
		h.State.writeMu.Unlock()
		if status == 404 {
			h.invalidPoll()
		}
	} else if device != nil {
		// Identity fields must be absent, including explicit nulls.
		var in struct {
			consoleJoinRequest
			Name        json.RawMessage `json:"name"`
			Group       json.RawMessage `json:"group"`
			Address     json.RawMessage `json:"address"`
			TokenSHA256 json.RawMessage `json:"token_sha256"`
			ExitPort    json.RawMessage `json:"exit_port"`
		}
		if decodeConsole(bytes.NewReader(data), &in) != nil || in.Name != nil || in.Group != nil ||
			in.Address != nil || in.TokenSHA256 != nil || in.Host != "" && in.Host != device.name {
			consoleError(w, 400, 0)
			return
		}
		if in.ExitPort != nil {
			if json.Unmarshal(in.ExitPort, &in.consoleJoinRequest.ExitPort) != nil || in.consoleJoinRequest.ExitPort == 0 {
				consoleError(w, 400, 0)
				return
			}
		}
		result, status = h.change(ip, device, in.consoleJoinRequest, tun)
	} else {
		// Ordinary joins must omit group, even an explicit null or empty string.
		var in struct {
			consoleJoinRequest
			Group json.RawMessage `json:"group"`
		}
		var input any = &in
		var secret string
		if keys := req.Header.Values("X-Liner-Join-Key"); keys != nil {
			if len(keys) != 1 || keys[0] == "" {
				consoleError(w, 400, 0)
				return
			}
			secret, input = keys[0], &in.consoleJoinRequest
		}
		if decodeConsole(bytes.NewReader(data), input) != nil || in.Group != nil {
			consoleError(w, 400, 0)
			return
		}
		result, status = h.submit(ip, in.consoleJoinRequest, secret)
	}
	if status != 0 {
		consoleError(w, status, 1)
		return
	}
	json.NewEncoder(w).Encode(consoleResult[consoleJoinResult]{result})
}

func validConsoleRoles(roles []string) bool {
	n := 0
	if slices.Contains(roles, "service") {
		n++
	}
	if slices.Contains(roles, "access") {
		n++
	}
	return n > 0 && n == len(roles)
}

func validConsolePorts(ports []uint16) bool {
	if len(ports) > 32 {
		return false
	}
	slices.Sort(ports)
	for i, p := range ports {
		if p == 0 || i > 0 && ports[i-1] == p {
			return false
		}
	}
	return true
}

func consoleRoutes(routes []string) ([]netip.Prefix, bool) {
	prefixes, aliases, ok := consoleAliasRoutes(routes)
	if !ok || len(aliases) != 0 {
		return nil, false
	}
	return prefixes, true
}

func consoleAliasRoutes(routes []string) ([]netip.Prefix, map[netip.Prefix]netip.Prefix, bool) {
	for _, route := range routes {
		if route == "" || strings.Contains(route, "|") {
			return nil, nil, false
		}
	}
	prefixes, aliases, err := parseNetAliasRoutes(strings.Join(routes, "|"))
	if err != nil {
		return nil, nil, false
	}
	slices.SortFunc(prefixes, func(a, b netip.Prefix) int {
		return a.Addr().Compare(b.Addr())
	})
	return prefixes, aliases, true
}

func consoleRoutesSubset(routes, limit []netip.Prefix) bool {
	var builder netipx.IPSetBuilder
	for _, p := range limit {
		builder.AddPrefix(p)
	}
	set, err := builder.IPSet()
	if err != nil {
		return false
	}
	for _, p := range routes {
		if !set.ContainsPrefix(p) {
			return false
		}
	}
	return true
}

func consoleRouteStrings(routes []netip.Prefix) []string {
	return consoleAliasStrings(routes, nil)
}

func consoleAliasStrings(routes []netip.Prefix, aliases map[netip.Prefix]netip.Prefix) []string {
	out := make([]string, len(routes))
	for i, p := range routes {
		out[i] = p.String()
		if alias, ok := aliases[p]; ok {
			out[i] += " via " + alias.String()
		}
	}
	return out
}

func consoleInheritAliases(routes []netip.Prefix, aliases map[netip.Prefix]netip.Prefix) (map[netip.Prefix]netip.Prefix, bool) {
	var next map[netip.Prefix]netip.Prefix
	for real, alias := range aliases {
		for _, p := range routes {
			if !real.Overlaps(p) {
				continue
			}
			// A set-wise subset may merge routes across an alias boundary.
			if p.Bits() < real.Bits() {
				return nil, false
			}
			if next == nil {
				next = make(map[netip.Prefix]netip.Prefix)
			}
			next[p] = netip.PrefixFrom(replaceNetPrefix(p.Addr(), real, alias), p.Bits())
		}
	}
	return next, true
}

func consoleCapabilities(roles []string, ports []uint16, routes []string, exitNode bool, exitPort uint16) ([]netip.Prefix, bool) {
	if !validConsoleCapabilities(roles, ports, exitNode || len(routes) != 0, exitPort) {
		return nil, false
	}
	return consoleRoutes(routes)
}

func validConsoleCapabilities(roles []string, ports []uint16, exit bool, exitPort uint16) bool {
	if !validConsoleRoles(roles) || !validConsolePorts(ports) || slices.Contains(roles, "service") != (len(ports) > 0 || exit) {
		return false
	}
	if exit {
		return len(ports) < 32 && !slices.Contains(ports, exitPort)
	}
	return exitPort == 0
}

func (h *HTTPWebConsoleHandler) submit(ip netip.Addr, in consoleJoinRequest, secret string) (consoleJoinResult, int) {
	var result consoleJoinResult
	h.State.writeMu.Lock()
	defer h.State.writeMu.Unlock()
	now := time.Now()
	h.sweepJoins(now)
	var key *consoleKey
	var submission [sha256.Size]byte
	if secret != "" {
		h.sweepKeys(now)
		digest := sha256.Sum256(s2b(secret))
		for _, k := range h.keys {
			if subtle.ConstantTimeCompare(digest[:], k.digest[:]) == 1 {
				key = k
			}
		}
		if key == nil || key.Revoked {
			return result, 403
		}
		// Include both digests and the original declaration before sorting or applying defaults.
		submission = sha256.Sum256(must(json.Marshal(in)))
		if key.Used {
			j := h.joins[key.joinID]
			if j == nil || subtle.ConstantTimeCompare(j.submission[:], submission[:]) != 1 {
				return result, 409
			}
			return consoleJoinResult{Status: "approved", ID: key.joinID}, 0
		}
	}
	token, ok := parseNetPassword(in.TokenSHA256)
	pairing, valid := parseNetPassword(in.PairingSHA256)
	if !ok || !valid || !validNetLabel(in.Host) || in.Name != "" && !validNetDeviceName(in.Name) {
		return result, 400
	}
	if in.Address != "" {
		addr, err := netip.ParseAddr(in.Address)
		if err != nil || !IsMemoryAddress(addr) {
			return result, 400
		}
	}
	exitPort := in.ExitPort
	if key == nil && (in.ExitNode || len(in.Routes) != 0) {
		exitPort = cmp.Or(exitPort, 3128)
	}
	routes, ok := consoleCapabilities(in.Roles, in.Ports, in.Routes, in.ExitNode, exitPort)
	if !ok || in.Group != "" && !validNetLabel(in.Group) {
		return result, 400
	}
	if key != nil {
		if in.Name != "" && in.Name != key.Name || in.Group != "" && in.Group != key.Group ||
			key.Address != "" && in.Address != "" && in.Address != key.Address ||
			in.ExitPort != 0 && in.ExitPort != key.ExitPort || in.ExitNode && !key.ExitNode {
			return result, 403
		}
		for _, role := range in.Roles {
			if !slices.Contains(key.Roles, role) {
				return result, 403
			}
		}
		for _, port := range in.Ports {
			if !slices.Contains(key.Ports, port) {
				return result, 403
			}
		}
		// The key's exit port is disjoint from every permitted service port.
		if in.ExitNode || len(routes) != 0 {
			exitPort = key.ExitPort
		}
		if !consoleRoutesSubset(routes, key.routes) {
			return result, 403
		}
		aliases, ok := consoleInheritAliases(routes, key.aliases)
		if !ok {
			return result, 403
		}
		d := &netDevice{
			name: key.Name, group: key.Group, password: token, ports: in.Ports,
			allowTunnel: slices.Contains(in.Roles, "service"), allowProxy: slices.Contains(in.Roles, "access"),
			routes: routes, aliases: aliases, exitNode: in.ExitNode, exitPort: exitPort,
		}
		if key.Allow != "" {
			d.allowNames = strings.Split(key.Allow, "|")
		}
		snap := h.State.snapshot.Load()
		if status := h.allocateNew(snap, d, cmp.Or(key.Address, in.Address), key); status != 0 {
			return result, status
		}
		var b [16]byte
		rand.Read(b[:])
		result.ID = strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:]))
		rows := maps.Clone(snap.byAddr)
		rows[d.address] = d
		if err := h.save(rows, os.Rename); err != nil {
			log.Error().Err(err).Str("key_id", key.ID).Msg("cannot update net device table")
			return result, 500
		}
		key.Used, key.joinID = true, result.ID
		delete(h.held, key.address)
		result.Status = "approved"
		h.joins[result.ID] = &consoleJoin{
			consolePending: consolePending{Type: "join", ID: result.ID, Submitted: time.Now()},
			token:          token, pairing: pairing, submission: submission,
			status: result.Status, approvedName: d.name,
		}
		log.Info().Str("key_id", key.ID).Str("action", "join").Msg("net console")
		return result, 0
	}
	in.ExitPort = exitPort
	return h.queueJoin(ip, in, &consoleJoin{routes: routes, token: token, pairing: pairing}, now)
}

func (h *HTTPWebConsoleHandler) change(ip netip.Addr, device *netDevice, in consoleJoinRequest, tun bool) (consoleJoinResult, int) {
	var result consoleJoinResult
	pairing, ok := parseNetPassword(in.PairingSHA256)
	if !ok {
		return result, 400
	}
	exit := in.ExitNode || len(in.Routes) != 0
	if exit {
		in.ExitPort = cmp.Or(in.ExitPort, device.exitPort, 3128)
		if device.exitPort != 0 && in.ExitPort != device.exitPort || slices.Contains(device.ports, in.ExitPort) ||
			in.ExitPort == device.relayPort {
			return result, 400
		}
	} else if in.ExitPort != 0 {
		return result, 400
	}
	if slices.Contains(in.Ports, device.exitPort) {
		return result, 400
	}
	var routes []netip.Prefix
	if !exit && len(in.Ports) == 0 {
		// A device may keep the service role after withdrawing its last publication.
		ok = validConsoleRoles(in.Roles)
	} else {
		routes, ok = consoleCapabilities(in.Roles, in.Ports, in.Routes, in.ExitNode, in.ExitPort)
	}
	if !ok {
		return result, 400
	}

	s := h.State
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	snap := s.snapshot.Load()
	prev := snap.byAddr[snap.byName[device.name]]
	if prev == nil || prev.generation != device.generation {
		return result, 409
	}
	now := time.Now()
	h.sweepJoins(now)
	d := *prev
	d.allowTunnel = slices.Contains(in.Roles, "service")
	d.allowProxy = slices.Contains(in.Roles, "access")
	d.ports, d.routes, d.exitNode = in.Ports, routes, in.ExitNode
	if !d.validRelay() {
		return result, 400
	}
	d.aliases, ok = consoleInheritAliases(routes, prev.aliases)
	_, subset := consolePorts(&in.Ports, prev.ports)
	if d.allowTunnel && !prev.allowTunnel || d.allowProxy && !prev.allowProxy || d.exitNode && !prev.exitNode ||
		!subset || !ok || !consoleRoutesSubset(routes, prev.routes) {
		return h.queueJoin(ip, in, &consoleJoin{
			consolePending: consolePending{Current: new(prev.grant(prev.aliases))},
			generation:     prev.generation, routes: routes, token: prev.password, pairing: pairing,
		}, now)
	}
	if prev.allowProxy && !d.allowProxy {
		d.allowNames, d.exit = nil, ""
	}
	rows := maps.Clone(snap.byAddr)
	rows[d.address] = &d
	if err := h.save(rows, os.Rename); err != nil {
		log.Error().Err(err).Str("action", "change").Msg("cannot update net device table")
		return result, 500
	}
	log.Info().Str("device", d.name).Str("action", "change").Msg("net console")
	snap = s.snapshot.Load()
	return h.approved(snap, snap.byAddr[d.address], tun), 0
}

// Called under writeMu for both new devices and changes that need approval.
func (h *HTTPWebConsoleHandler) queueJoin(ip netip.Addr, in consoleJoinRequest, pending *consoleJoin, now time.Time) (consoleJoinResult, int) {
	total, from := 0, 0
	for _, j := range h.joins {
		if j.status == "pending" && !j.expired(now) {
			total++
			if j.RemoteIP == ip {
				from++
			}
		}
	}
	if total >= 64 || from >= 4 {
		return consoleJoinResult{}, 429
	}

	var b [21]byte
	rand.Read(b[:])
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	pending.ID, pending.Code = strings.ToLower(enc.EncodeToString(b[:16])), enc.EncodeToString(b[16:])
	if current := pending.Current; current != nil {
		pending.Type = "change"
		pending.Host, pending.Name, pending.Address = current.Name, current.Name, current.Address
	} else {
		pending.Type = "join"
		pending.Host, pending.Name, pending.Address = in.Host, in.Name, in.Address
	}
	pending.Roles, pending.Ports = in.Roles, append([]uint16{}, in.Ports...)
	pending.Routes = consoleRouteStrings(pending.routes)
	pending.ExitNode, pending.ExitPort = in.ExitNode, in.ExitPort
	pending.RemoteIP, pending.Submitted = ip, now
	pending.status = "pending"
	h.joins[pending.ID] = pending
	return consoleJoinResult{Status: pending.status, ID: pending.ID, Code: pending.Code}, 0
}

func (d *netDevice) grant(aliases map[netip.Prefix]netip.Prefix) ConsoleGrant {
	g := ConsoleGrant{
		Name: d.name, Group: d.group, Address: d.address.String(), Ports: append([]uint16{}, d.ports...), Allow: strings.Join(d.allowNames, "|"),
		Routes: consoleAliasStrings(d.routes, aliases), ExitNode: d.exitNode, ExitPort: d.exitPort, Exit: d.exit,
	}
	if d.allowTunnel {
		g.Roles = append(g.Roles, "service")
	}
	if d.allowProxy {
		g.Roles = append(g.Roles, "access")
	}
	return g
}

func (h *HTTPWebConsoleHandler) names(snap *netSnapshot, d *netDevice) consoleNames {
	out := consoleNames{TTL: netNameTTL, Items: []consoleName{}}
	for _, dst := range snap.byAddr {
		g := h.State.groups[dst.group]
		if !dst.allowTunnel || len(dst.ports) == 0 || !g.lan.IsValid() || !d.allows(dst) {
			continue
		}
		out.Items = append(out.Items, consoleName{
			Name:    dst.name + ".liner",
			Address: replaceNetPrefix(dst.address, g.subnet, g.lan),
		})
	}
	slices.SortFunc(out.Items, func(a, b consoleName) int { return cmp.Compare(a.Name, b.Name) })
	return out
}

func (h *HTTPWebConsoleHandler) approved(snap *netSnapshot, d *netDevice, tun bool) consoleJoinResult {
	g := d.grant(nil)
	out := consoleJoinResult{Status: "approved", ConsoleGrant: &g}
	for _, name := range slices.Sorted(maps.Keys(h.State.groups)) {
		out.Groups = append(out.Groups, h.State.groups[name].consoleSubnet(name))
	}
	if d.allowProxy {
		out.AvailableRoutes = []string{}
		if tun {
			out.TunRoutes = []string{}
		}
		for _, r := range snap.routes {
			dst := snap.byAddr[r.address]
			if d.allows(dst) {
				prefix := r.prefix.String()
				out.AvailableRoutes = append(out.AvailableRoutes, prefix)
				// Only the entry knows which visible aliases belong to this gateway.
				if tun && r.address != d.address {
					out.TunRoutes = append(out.TunRoutes, prefix)
				}
			}
		}
	}
	return out
}

func (h *HTTPWebConsoleHandler) allocateNew(snap *netSnapshot, d *netDevice, requested string, key *consoleKey) int {
	if _, exists := snap.byName[d.name]; exists || h.State.hosts[d.name] != "" {
		return 409
	}
	if consoleRouteConflict(snap, d) {
		return 409
	}
	return h.allocate(snap, d, requested, key)
}

func consoleAliasConflict(routes []netip.Prefix, aliases map[netip.Prefix]netip.Prefix) bool {
	for real, alias := range aliases {
		for _, other := range routes {
			if other != real && alias.Overlaps(cmp.Or(aliases[other], other)) {
				return true
			}
		}
	}
	return false
}

func consoleRouteConflict(snap *netSnapshot, d *netDevice) bool {
	if consoleAliasConflict(d.routes, d.aliases) {
		return true
	}
	// A set may also move the device to a different address.
	old := snap.byName[d.name]
	for _, real := range d.routes {
		p := cmp.Or(d.aliases[real], real)
		if snap.overlapsLAN(p) {
			return true
		}
		i, _ := searchNetRoute(snap.routes, p.Addr())
		// A wider prefix can cover both this device's old routes and another device's.
		for ; i < len(snap.routes) && snap.routes[i].prefix.Overlaps(p); i++ {
			if snap.routes[i].address != old {
				return true
			}
		}
	}
	return false
}

// Called under writeMu. Only the consuming key can claim its held address.
func (h *HTTPWebConsoleHandler) allocate(snap *netSnapshot, d *netDevice, requested string, key *consoleKey) int {
	s := h.State
	g, ok := s.groups[d.group]
	if !ok {
		return 400
	}
	now := time.Now()
	reserved := g.reserved[d.name]
	if reserved.IsValid() {
		if requested != "" && requested != reserved.String() {
			return 409
		}
		requested = reserved.String()
	}
	if requested != "" && requested != "auto" {
		addr, err := netip.ParseAddr(requested)
		if err != nil || !g.host(addr) {
			return 400
		}
		if addr == d.address {
			return 0
		}
		s.mu.Lock()
		busy := s.occupied[addr] != 0
		s.mu.Unlock()
		if busy || snap.byAddr[addr] != nil || now.Before(s.reuseAfter[addr]) || g.owners[addr] != "" && addr != reserved ||
			h.held[addr] != nil && h.held[addr] != key {
			return 409
		}
		d.address = addr
		return 0
	}
	for addr := g.subnet.Addr().Next(); g.host(addr); addr = addr.Next() {
		if g.owners[addr] != "" || snap.byAddr[addr] != nil || h.held[addr] != nil || now.Before(s.reuseAfter[addr]) {
			continue
		}
		s.mu.Lock()
		busy := s.occupied[addr] != 0
		s.mu.Unlock()
		if !busy {
			d.address = addr
			return 0
		}
	}
	return 409
}

func consolePorts(ports *[]uint16, current []uint16) ([]uint16, bool) {
	if ports == nil {
		return current, true
	}
	if !validConsolePorts(*ports) {
		return nil, false
	}
	for _, p := range *ports {
		if !slices.Contains(current, p) {
			return nil, false
		}
	}
	return *ports, true
}

func consoleNarrowRoutes(routes []string, current []netip.Prefix) ([]netip.Prefix, map[netip.Prefix]netip.Prefix, bool) {
	next, aliases, ok := consoleAliasRoutes(routes)
	return next, aliases, ok && consoleRoutesSubset(next, current)
}

// Called under writeMu. A short TTL must not cut off retries during pickup.
func (h *HTTPWebConsoleHandler) sweepKeys(now time.Time) {
	maps.DeleteFunc(h.keys, func(_ string, k *consoleKey) bool {
		if now.Before(k.Expires) || k.Used && h.joins[k.joinID] != nil {
			return false
		}
		if h.held[k.address] == k {
			delete(h.held, k.address)
		}
		return true
	})
}

func (h *HTTPWebConsoleHandler) createKey(in consoleKeyRequest, user string, now time.Time) (any, int) {
	ttl, err := time.ParseDuration(cmp.Or(in.TTL, "1h"))
	group := cmp.Or(in.Group, "default")
	allow := *cmp.Or(in.Allow, h.Config.DefaultAllow, new("*"))
	if err != nil || ttl <= 0 || !validNetDeviceName(in.Name) || !validNetAllow(allow) || in.Address == "auto" {
		return nil, 400
	}
	if _, ok := h.State.groups[group]; !ok {
		return nil, 400
	}
	port := in.ExitPort
	if in.ExitNode || len(in.Routes) != 0 {
		port = cmp.Or(port, 3128)
	}
	routes, aliases, ok := consoleAliasRoutes(in.Routes)
	if !ok || !validConsoleCapabilities(in.Roles, in.Ports, in.ExitNode || len(routes) != 0, port) {
		return nil, 400
	}
	// A key binds an upper limit. Check the granted subset against the snapshot at consumption.
	if consoleAliasConflict(routes, aliases) {
		return nil, 409
	}
	snap := h.State.snapshot.Load()
	if _, exists := snap.byName[in.Name]; exists || h.State.hosts[in.Name] != "" {
		return nil, 409
	}
	for _, k := range h.keys {
		if !k.Used && !k.Revoked && k.Name == in.Name {
			return nil, 409
		}
	}
	d := netDevice{name: in.Name, group: group}
	if in.Address != "" {
		if status := h.allocate(snap, &d, in.Address, nil); status != 0 {
			return nil, status
		}
	}
	enc := base32.StdEncoding.WithPadding(base32.NoPadding)
	var b [37]byte
	rand.Read(b[:])
	secret := "lj_" + strings.ToLower(enc.EncodeToString(b[:32]))
	id := "k_" + strings.ToLower(enc.EncodeToString(b[32:]))
	for h.keys[id] != nil {
		rand.Read(b[32:])
		id = "k_" + strings.ToLower(enc.EncodeToString(b[32:]))
	}
	k := &consoleKey{
		consoleKeyInfo: consoleKeyInfo{
			ID: id, Name: in.Name, Group: group, Address: in.Address, Roles: in.Roles,
			Ports: append([]uint16{}, in.Ports...), Routes: consoleAliasStrings(routes, aliases),
			ExitNode: in.ExitNode, ExitPort: port, Allow: allow, Expires: now.Add(ttl),
		},
		digest: sha256.Sum256(s2b(secret)), routes: routes, aliases: aliases, address: d.address,
	}
	h.keys[id] = k
	if k.address.IsValid() {
		h.held[k.address] = k
	}
	log.Info().Str("console_user", user).Str("key_id", id).Str("action", "keys").Msg("net console")
	return consoleKeyResult{k.consoleKeyInfo, secret}, 0
}

func (h *HTTPWebConsoleHandler) write(req *http.Request, user, action string) (any, int) {
	var key consoleKeyRequest
	var approve consoleApproveRequest
	var deny consoleDenyRequest
	var revoke consoleRevokeRequest
	var set consoleSetRequest
	var input any
	switch action {
	case "keys":
		input = &key
	case "approve":
		input = &approve
	case "deny", "keys/revoke":
		input = &deny
	case "revoke":
		input = &revoke
	case "set":
		input = &set
	}
	if decodeConsole(req.Body, input) != nil {
		return nil, 400
	}

	s := h.State
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	now := time.Now()
	h.sweepJoins(now)
	h.sweepKeys(now)
	switch action {
	case "keys":
		return h.createKey(key, user, now)
	case "keys/revoke":
		if deny.ID == "" {
			return nil, 400
		}
		k := h.keys[deny.ID]
		if k == nil {
			return nil, 404
		}
		if k.Used || k.Revoked {
			return nil, 409
		}
		k.Revoked = true
		delete(h.held, k.address)
		log.Info().Str("console_user", user).Str("key_id", k.ID).Str("action", action).Msg("net console")
		return deny, 0
	}
	snap := s.snapshot.Load()
	var j *consoleJoin
	var prev *netDevice
	var d netDevice
	var allow *string
	var result any
	if action == "approve" || action == "deny" {
		id := cmp.Or(approve.ID, deny.ID)
		if id == "" {
			return nil, 400
		}
		j = h.joins[id]
		if j == nil {
			return nil, 404
		}
		if j.status != "pending" || j.expired(time.Now()) {
			return nil, 409
		}
		if action == "deny" {
			j.status = "denied"
			log.Info().Str("console_user", user).Str("device", j.Name).Str("action", action).Msg("net console")
			return consoleJoinResult{Status: j.status}, 0
		}
		if j.Type == "change" {
			prev = snap.byAddr[snap.byName[j.Name]]
			if prev == nil || prev.generation != j.generation {
				return nil, 409
			}
			if approve.Group != "" && approve.Group != prev.group {
				return nil, 400
			}
			d = *prev
			d.ports, d.routes, d.aliases, d.exitNode = nil, nil, nil, false
		} else {
			d.group = cmp.Or(approve.Group, "default")
			d.password = j.token
		}
		d.name = approve.Name
		if !validNetDeviceName(d.name) || !validConsoleRoles(approve.Roles) ||
			j.Name != "" && j.Name != d.name || j.Address != "" && approve.Address != "" && approve.Address != j.Address ||
			approve.Address == "auto" {
			return nil, 400
		}
		for _, role := range approve.Roles {
			if !slices.Contains(j.Roles, role) {
				return nil, 400
			}
		}
		d.allowTunnel = slices.Contains(approve.Roles, "service")
		d.allowProxy = slices.Contains(approve.Roles, "access")
		ports, ok := consolePorts(approve.Ports, j.Ports)
		if !ok || !d.allowTunnel && approve.Ports != nil && len(ports) > 0 {
			return nil, 400
		}
		if !d.allowTunnel && approve.Routes != nil && len(*approve.Routes) > 0 ||
			approve.ExitPort != nil && *approve.ExitPort != j.ExitPort ||
			approve.ExitNode != nil && *approve.ExitNode && (!j.ExitNode || !d.allowTunnel) {
			return nil, 400
		}
		if d.allowTunnel {
			d.ports = ports
			d.routes = j.routes
			if approve.Routes != nil {
				d.routes, d.aliases, ok = consoleNarrowRoutes(*approve.Routes, j.routes)
			} else if prev != nil {
				d.aliases, ok = consoleInheritAliases(j.routes, prev.aliases)
			}
			if !ok {
				return nil, 400
			}
			d.exitNode = j.ExitNode && (approve.ExitNode == nil || *approve.ExitNode)
			if d.hasExit() {
				d.exitPort = j.ExitPort
			}
		}
		if prev != nil {
			if consoleRouteConflict(snap, &d) {
				return nil, 409
			}
			allow = approve.Allow
		} else {
			if status := h.allocateNew(snap, &d, cmp.Or(approve.Address, j.Address), nil); status != 0 {
				return nil, status
			}
			defaultAllow := "*"
			allow = cmp.Or(approve.Allow, h.Config.DefaultAllow, &defaultAllow)
		}
	} else {
		name := cmp.Or(set.Name, revoke.Name)
		if !validNetDeviceName(name) {
			return nil, 400
		}
		prev = snap.byAddr[snap.byName[name]]
		if prev == nil {
			return nil, 404
		}
		d = *prev
		if action == "set" {
			if set.Group == nil && set.Address == nil && set.Ports == nil && set.Allow == nil &&
				set.Routes == nil && set.ExitNode == nil && set.Exit == nil && set.Relay == nil {
				return nil, 400
			}
			if set.Group != nil {
				d.group = *set.Group
			}
			if set.Address != nil || d.group != prev.group {
				var addr string
				if set.Address != nil {
					addr = *set.Address
					if addr == "" {
						return nil, 400
					}
				}
				if status := h.allocate(snap, &d, addr, nil); status != 0 {
					return nil, status
				}
			}
			ports, ok := consolePorts(set.Ports, d.ports)
			if !ok {
				return nil, 400
			}
			d.ports = ports
			if set.Routes != nil {
				d.routes, d.aliases, ok = consoleNarrowRoutes(*set.Routes, prev.routes)
				if !ok {
					return nil, 400
				}
				if consoleRouteConflict(snap, &d) {
					return nil, 409
				}
			}
			if set.ExitNode != nil {
				if *set.ExitNode {
					return nil, 400
				}
				d.exitNode = false
			}
			if set.Exit != nil {
				if !d.allowProxy {
					return nil, 400
				}
				d.exit = *set.Exit
				if d.exit == "none" {
					d.exit = ""
				} else {
					dst := snap.byAddr[snap.byName[d.exit]]
					if dst == nil || !dst.exitNode || d.exit == d.name && !d.exitNode {
						return nil, 400
					}
				}
			}
			if set.Relay != nil {
				if !validNetRelay(*set.Relay) {
					return nil, 400
				}
				d.setRelay(*set.Relay)
			}
			allow = set.Allow
		}
	}
	if !d.validRelay() {
		return nil, 400
	}
	if allow != nil {
		if !validNetAllow(*allow) {
			return nil, 400
		}
		d.allowNames = nil
		if *allow != "" {
			d.allowNames = strings.Split(*allow, "|")
		}
	}
	if prev != nil && prev.allowProxy && !d.allowProxy {
		d.allowNames, d.exit = nil, ""
	}
	rows := maps.Clone(snap.byAddr)
	delete(rows, snap.byName[d.name])
	if action != "revoke" {
		rows[d.address] = &d
	}
	if err := h.save(rows, os.Rename); err != nil {
		if errors.Is(err, errNetRelayConflict) {
			return nil, 409
		}
		log.Error().Err(err).Str("action", action).Msg("cannot update net device table")
		return nil, 500
	}
	if action == "revoke" {
		// A subsequent join can even reuse the same token digest.
		for _, old := range h.joins {
			if old.approvedName == d.name {
				old.status = "expired"
			}
		}
		result = revoke
	} else {
		if action == "approve" {
			j.status, j.approvedName = "approved", d.name
		}
		snap = s.snapshot.Load()
		saved := snap.byAddr[d.address]
		out := h.approved(snap, saved, false)
		if len(saved.aliases) != 0 {
			out.Routes = consoleAliasStrings(saved.routes, saved.aliases)
		}
		result = out
	}
	log.Info().Str("console_user", user).Str("device", d.name).Str("action", action).Msg("net console")
	return result, 0
}

func sameConsoleTable(path string, recorded os.FileInfo) bool {
	f, info, err := openNetTable(path)
	if err != nil || f == nil {
		return false
	}
	f.Close()
	return os.SameFile(info, recorded)
}

func (h *HTTPWebConsoleHandler) save(rows map[netip.Addr]*netDevice, rename func(string, string) error) error {
	s, c := h.State, h.Config
	verify := func() error {
		if !sameConsoleTable(c.DeviceTable, s.deviceFile) || !sameConsoleTable(c.AdminTable, s.adminFile) {
			return errors.New("net table missing or replaced at runtime; restart required")
		}
		return nil
	}
	if err := verify(); err != nil {
		return err
	}
	// Cascade by name so moving an exit to a different address keeps its users.
	prev := s.snapshot.Load()
	removed := make(map[string]bool)
	for _, d := range prev.byAddr {
		if d.exitNode {
			removed[d.name] = true
		}
	}
	for _, d := range rows {
		if d.exitNode {
			delete(removed, d.name)
		}
		if old := prev.byAddr[prev.byName[d.name]]; old != nil {
			if old.exitPort != 0 && old.exitPort != d.exitPort {
				return errors.New("cannot change exit_port")
			}
			if old.relayPort != 0 && old.relayPort != d.relayPort {
				return errors.New("cannot change relay_port")
			}
		}
	}
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	w.Write(strings.Split(netDeviceHeader, ","))
	flag := func(b bool) string {
		if b {
			return "1"
		}
		return "0"
	}
	for _, addr := range slices.SortedFunc(maps.Keys(rows), netip.Addr.Compare) {
		d := rows[addr]
		ports := make([]string, len(d.ports))
		for i, p := range d.ports {
			ports[i] = strconv.Itoa(int(p))
		}
		routes := consoleAliasStrings(d.routes, d.aliases)
		exit := d.exit
		if removed[exit] {
			exit = ""
		}
		var exitPort, relayPort string
		if d.exitPort != 0 {
			exitPort = strconv.Itoa(int(d.exitPort))
		}
		if d.relayPort != 0 {
			relayPort = strconv.Itoa(int(d.relayPort))
		}
		w.Write([]string{
			d.name, fmt.Sprintf("0x%x", d.password), d.group, addr.String(),
			flag(d.allowTunnel), flag(d.allowProxy), strings.Join(ports, "|"), strings.Join(d.allowNames, "|"),
			strings.Join(routes, "|"), flag(d.exitNode), exit, exitPort, strings.Join(d.relay, "|"), relayPort,
		})
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	next, err := parseNetDevices(bytes.NewReader(buf.Bytes()), s.groups)
	if err != nil {
		return fmt.Errorf("invalid candidate table: %w", err)
	}

	tmp := filepath.Join(filepath.Dir(c.DeviceTable), ".devices-"+rand.Text())
	f, err := createPrivateFile(tmp)
	if err != nil {
		return err
	}
	var info os.FileInfo
	if _, err = f.Write(buf.Bytes()); err == nil {
		err = f.Sync()
	}
	if err == nil {
		info, err = f.Stat()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = verify()
	}
	if err == nil {
		err = rename(tmp, c.DeviceTable)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	s.publish(next, info)
	return nil
}

func (h *HTTPWebConsoleHandler) view(action string) any {
	s := h.State
	switch action {
	case "keys":
		out := consoleList[consoleKeyInfo]{Items: []consoleKeyInfo{}}
		s.writeMu.Lock()
		now := time.Now()
		h.sweepJoins(now)
		h.sweepKeys(now)
		for _, k := range h.keys {
			out.Items = append(out.Items, k.consoleKeyInfo)
		}
		s.writeMu.Unlock()
		slices.SortFunc(out.Items, func(a, b consoleKeyInfo) int { return cmp.Compare(a.ID, b.ID) })
		return out
	case "pending":
		out := consoleList[consolePending]{Items: []consolePending{}}
		s.writeMu.Lock()
		now := time.Now()
		for _, j := range h.joins {
			if j.status == "pending" && !j.expired(now) {
				item := j.consolePending
				item.Roles = slices.Clone(item.Roles)
				item.Ports = slices.Clone(item.Ports)
				item.Routes = slices.Clone(item.Routes)
				out.Items = append(out.Items, item)
			}
		}
		s.writeMu.Unlock()
		slices.SortFunc(out.Items, func(a, b consolePending) int { return a.Submitted.Compare(b.Submitted) })
		return out
	case "groups":
		out := consoleList[consoleGroup]{Items: []consoleGroup{}}
		requests := map[netip.Addr][]string{}
		s.writeMu.Lock()
		now := time.Now()
		h.sweepJoins(now)
		h.sweepKeys(now)
		for _, j := range h.joins {
			if j.Type != "change" && j.Address != "" && j.status == "pending" && !j.expired(now) {
				addr, _ := netip.ParseAddr(j.Address)
				requests[addr] = append(requests[addr], j.Name)
			}
		}
		s.mu.Lock()
		snap := s.snapshot.Load()
		occupied := maps.Clone(s.occupied)
		s.mu.Unlock()
		for addr := range h.held {
			occupied[addr]++
		}
		s.writeMu.Unlock()
		for _, name := range slices.Sorted(maps.Keys(s.groups)) {
			g := s.groups[name]
			item := consoleGroup{
				consoleSubnet: g.consoleSubnet(name),
				Expose:        g.expose,
				Capacity:      1<<(32-g.subnet.Bits()) - 2,
				Used:          len(g.owners),
				Conflicts:     []string{},
			}
			for addr, d := range snap.byAddr {
				if d.group == name && g.owners[addr] == "" {
					item.Used++
				}
			}
			for addr := range occupied {
				if g.subnet.Contains(addr) && snap.byAddr[addr] == nil && g.owners[addr] == "" {
					item.Used++
				}
			}
			for addr, names := range requests {
				if g.subnet.Contains(addr) && (!g.host(addr) || len(names) > 1 || snap.byAddr[addr] != nil || occupied[addr] > 0 ||
					g.owners[addr] != "" && g.owners[addr] != names[0]) {
					item.Conflicts = append(item.Conflicts, addr.String())
				}
			}
			item.Utilization = float64(item.Used) / float64(item.Capacity)
			slices.Sort(item.Conflicts)
			out.Items = append(out.Items, item)
		}
		return out
	case "routes":
		var out struct {
			consoleList[consoleRoute]
			consoleLearnedRoutes
		}
		out.Items = []consoleRoute{}
		s.mu.Lock()
		snap := s.snapshot.Load()
		// Both maps are replaced, never mutated, after a rebuild.
		learned, conflicts := *s.learned.Load(), s.conflicts
		for _, d := range snap.byAddr {
			if !d.hasExit() {
				continue
			}
			_, online := s.exits.Load(d.name)
			out.Items = append(out.Items, consoleRoute{
				Name: d.name, Routes: consoleAliasStrings(d.routes, d.aliases), ExitNode: d.exitNode, ExitPort: d.exitPort, Online: online,
			})
		}
		s.mu.Unlock()
		slices.SortFunc(out.Items, func(a, b consoleRoute) int { return cmp.Compare(a.Name, b.Name) })
		out.Learned = make([]consoleLearnedRoute, 0, len(learned))
		for _, name := range slices.Sorted(maps.Keys(learned)) {
			r := learned[name]
			out.Learned = append(out.Learned, consoleLearnedRoute{name, r.nextHop, len(r.path), r.path})
		}
		out.Conflicts = make([]consoleRelayConflict, 0, len(conflicts))
		for key, owner := range conflicts {
			out.Conflicts = append(out.Conflicts, consoleRelayConflict{key.name, key.nextHop, owner})
		}
		slices.SortFunc(out.Conflicts, func(a, b consoleRelayConflict) int {
			return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.NextHop, b.NextHop))
		})
		return out
	case "services":
		out := consoleList[consoleService]{Items: []consoleService{}}
		s.mu.Lock()
		snap := s.snapshot.Load()
		for _, a := range s.accounts {
			for _, r := range a.online {
				if r.exit || r.relay {
					continue
				}
				out.Items = append(out.Items, consoleService{
					Name: r.name + ".liner:" + strconv.Itoa(int(r.listen.Port())), Address: r.md.Address, Group: snap.byAddr[r.listen.Addr()].group,
					Since: time.Unix(0, r.md.CreatedAt).UTC(), Streams: r.streams.Load() & math.MaxInt64,
				})
			}
		}
		s.mu.Unlock()
		slices.SortFunc(out.Items, func(a, b consoleService) int { return cmp.Compare(a.Name, b.Name) })
		return out
	default:
		out := consoleList[consoleDevice]{Items: []consoleDevice{}}
		s.mu.Lock()
		snap := s.snapshot.Load()
		accounts := make(map[string]consoleDevice, len(s.accounts))
		for name, a := range s.accounts {
			out.Forcing += a.forcing
			accounts[name] = consoleDevice{Online: len(a.online) > 0, Forcing: a.forcing}
		}
		s.mu.Unlock()
		for _, name := range slices.Sorted(maps.Keys(snap.byName)) {
			item := accounts[name]
			d := snap.byAddr[snap.byName[name]]
			item.ConsoleGrant = d.grant(d.aliases)
			item.Relay, item.RelayPort = strings.Join(d.relay, "|"), d.relayPort
			if last := d.recent.Load(); last != nil {
				item.LastAuth = last.at.UTC().Format(time.RFC3339)
				item.RemoteIP = last.ip.String()
			}
			out.Items = append(out.Items, item)
		}
		return out
	}
}
