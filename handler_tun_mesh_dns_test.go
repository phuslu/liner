package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/phuslu/fastdns"
	"github.com/phuslu/log"
)

const tunMeshDNSReply = `{"ttl":30,"items":[{"name":"nas.liner","address":"10.201.0.10"}]}`

func tunMeshDNSTestHandler(t *testing.T, serve http.HandlerFunc) *TunHandler {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name, token, ok := r.BasicAuth()
		if !ok || name != "pc.liner" || token != netTestToken || len(r.Header.Values("Authorization")) != 1 || r.Header.Get("Proxy-Authorization") != "" || r.Method != "GET" || r.RequestURI != "/console/api/names" {
			t.Error("invalid names request or credentials")
			w.WriteHeader(403)
			return
		}
		serve(w, r)
	}))
	t.Cleanup(srv.Close)
	h := &TunHandler{ctx: t.Context(), meshPin: new(tunMeshPin), meshRoutes: []netip.Prefix{netip.MustParsePrefix("10.201.0.0/24")}}
	if err := h.setupMeshSelf("https://pc.liner:"+netTestToken+"@"+srv.Listener.Addr().String(), nil); err != nil {
		t.Fatal(err)
	}
	h.meshClient.Transport = srv.Client().Transport
	ip := netip.MustParseAddr("127.0.0.1")
	h.meshPin.ip.Store(&ip)
	h.DnsResolver = &DnsResolver{Client: &fastdns.Client{Dialer: tunTestDialer(func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected DNS upstream request")
		return nil, errors.ErrUnsupported
	})}}
	return h
}

func tunMeshDNSQuery(name string, typ fastdns.Type, class fastdns.Class) []byte {
	var msg fastdns.Message
	msg.SetRequestQuestion(strings.TrimSuffix(name, "."), typ, class)
	msg.Raw[2] |= 2 // TC must not be reflected
	msg.Raw[11] = 1
	return append(msg.Raw, 0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0) // OPT
}

func checkTunMeshDNS(t *testing.T, q, answer []byte, code fastdns.Rcode, address string) uint32 {
	t.Helper()
	var msg fastdns.Message
	if err := fastdns.ParseMessage(&msg, answer, true); err != nil {
		t.Fatalf("parse answer: %v (%x)", err, answer)
	}
	f := msg.Header.Flags
	if f.QR() != 1 || f.RA() != 1 || f.RD() != q[2]&1 || f.TC() != 0 || f.Rcode() != code ||
		msg.Header.QDCount != 1 || msg.Header.NSCount != 0 || msg.Header.ARCount != 0 ||
		!bytes.Equal(answer[:2], q[:2]) || !bytes.Equal(answer[12:16+len(msg.Question.Name)], q[12:len(q)-11]) {
		t.Fatalf("unexpected DNS header or question: %x for %x, want %v", answer, q, code)
	}
	if address == "" {
		if msg.Header.ANCount != 0 || len(answer) != len(q)-11 {
			t.Fatalf("expected empty answer: %x", answer)
		}
		return 0
	}
	records := msg.Records()
	if len(answer) != len(q)-11+16 || msg.Header.ANCount != 1 || !records.Next() {
		t.Fatalf("missing A record: %x", answer)
	}
	r := records.Item()
	if r.Type != fastdns.TypeA || r.Class != fastdns.ClassINET || !bytes.Equal(r.Data, netip.MustParseAddr(address).AsSlice()) || r.TTL >= netNameTTL || r.TTL == 0 {
		t.Fatalf("unexpected A record: %+v", r)
	}
	return r.TTL
}

func exchangeMeshDNS(t *testing.T, h *TunHandler, q []byte, code fastdns.Rcode, address string) uint32 {
	t.Helper()
	var buf [512]byte
	n, err := h.exchangeTunDNS(TunRequest{}, buf[:copy(buf[:], q)], buf[:])
	if err != nil {
		t.Fatal(err)
	}
	return checkTunMeshDNS(t, q, buf[:n], code, address)
}

func TestTunMeshDNSAnswers(t *testing.T) {
	var calls atomic.Int32
	h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.WriteString(w, tunMeshDNSReply)
	})
	h.Config.DisableIpv6 = true
	for _, tc := range []struct {
		name string
		typ  fastdns.Type
		code fastdns.Rcode
		addr string
	}{
		{"NaS.LiNeR.", fastdns.TypeA, fastdns.RcodeNoError, "10.201.0.10"},
		{"nas.liner", fastdns.TypeAAAA, fastdns.RcodeNoError, ""},
		{"nas.liner", fastdns.TypeTXT, fastdns.RcodeNoError, ""},
		{"LiNeR.", fastdns.TypeA, fastdns.RcodeNoError, ""},
		{"bad.liner", fastdns.TypeAAAA, fastdns.RcodeNXDomain, ""},
		{"sub.nas.liner", fastdns.TypeA, fastdns.RcodeNXDomain, ""},
	} {
		q := tunMeshDNSQuery(tc.name, tc.typ, fastdns.ClassINET)
		if tc.typ == fastdns.TypeTXT {
			q[2] &^= 1
		}
		exchangeMeshDNS(t, h, q, tc.code, tc.addr)
	}
	exchangeMeshDNS(t, h, tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassCHAOS), fastdns.RcodeRefused, "")
	if calls.Load() != 1 {
		t.Fatalf("names requests: %d", calls.Load())
	}
}

func TestTunMeshDNSMalformed(t *testing.T) {
	h := tunMeshDNSTestHandler(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected names request") })
	h.Config.DisableIpv6 = true
	q := tunMeshDNSQuery("nas.liner", fastdns.TypeAAAA, fastdns.ClassINET)
	for _, change := range []func([]byte){
		func(b []byte) { b[2] |= 0x80 },
		func(b []byte) { b[2] |= 0x28 },
		func(b []byte) { b[5] = 2 },
		func(b []byte) { b[12] = 10 },
		func(b []byte) { b[16] = 6 },
		func(b []byte) { b[12], b[13] = 0xc0, 12 },
		func(b []byte) { b[16], b[17] = 0xc0, 12 },
	} {
		bad := bytes.Clone(q)
		change(bad)
		if n, err := h.exchangeTunDNS(TunRequest{}, bad, bad); err == nil || n != 0 {
			t.Errorf("accepted invalid query: %x", bad)
		}
	}
	for _, bad := range [][]byte{
		q[:11], q[:25],
		tunMeshDNSQuery(strings.Repeat("a", 64)+".liner", fastdns.TypeA, fastdns.ClassINET),
		tunMeshDNSQuery(strings.Repeat(strings.Repeat("a", 63)+".", 4)+"liner", fastdns.TypeA, fastdns.ClassINET),
	} {
		if n, err := h.exchangeTunDNS(TunRequest{}, bad, bad); err == nil || n != 0 {
			t.Errorf("accepted invalid query: %x", bad)
		}
	}
	// A single label containing a literal dot is not a child of liner.
	h.DnsResolver = nil
	q[12], q[16] = 9, '.'
	exchangeMeshDNS(t, h, q, fastdns.RcodeRefused, "")
}

func TestTunMeshDNSExpiry(t *testing.T) {
	var calls atomic.Int32
	started := make(chan time.Time, 1)
	h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 1:
			started <- time.Now()
			io.WriteString(w, strings.Replace(tunMeshDNSReply, "30", "9", 1))
		case 2:
			io.WriteString(w, strings.Replace(tunMeshDNSReply, "30", "9999", 1))
		case 3:
			io.WriteString(w, `{"ttl":30,"items":[]}`)
		default:
			w.WriteHeader(403)
		}
	})
	q := tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET)
	ttl := exchangeMeshDNS(t, h, q, fastdns.RcodeNoError, "10.201.0.10")
	names := h.meshNames.Load()
	if ttl > 8 || names.expires.After((<-started).Add(9*time.Second)) {
		t.Fatal("TTL not measured from request start")
	}
	names.expires = time.Now().Add(3500 * time.Millisecond)
	if got := exchangeMeshDNS(t, h, q, fastdns.RcodeNoError, "10.201.0.10"); got != 3 || calls.Load() != 1 {
		t.Fatalf("cached TTL = %d", got)
	}
	names.expires = time.Now().Add(500 * time.Millisecond)
	exchangeMeshDNS(t, h, q, fastdns.RcodeNoError, "10.201.0.10")
	if calls.Load() != 2 || time.Until(h.meshNames.Load().expires) > netNameTTL*time.Second {
		t.Fatal("subsecond refresh or TTL cap failed")
	}
	h.meshNames.Load().expires = time.Now().Add(-time.Second)
	exchangeMeshDNS(t, h, q, fastdns.RcodeNXDomain, "")
	if calls.Load() != 3 || len(h.meshNames.Load().items) != 0 {
		t.Fatal("revocation did not replace snapshot")
	}
	h.meshNames.Load().expires = time.Now().Add(-time.Second)
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	if h.meshNames.Load() != nil || calls.Load() != 4 {
		t.Fatal("kept expired table")
	}
}

func TestTunMeshDNSGeneration(t *testing.T) {
	var calls atomic.Int32
	pin := new(tunMeshPin)
	publish := func() { ip := netip.MustParseAddr("127.0.0.1"); pin.ip.Store(&ip) }
	h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		switch calls.Add(1) {
		case 2:
			publish()
		case 3:
			w.WriteHeader(401)
			return
		}
		io.WriteString(w, tunMeshDNSReply)
	})
	h.meshPin = pin
	q := tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET)
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	if calls.Load() != 0 {
		t.Fatal("queried unpublished entry")
	}
	publish()
	exchangeMeshDNS(t, h, q, fastdns.RcodeNoError, "10.201.0.10")
	publish()
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	if calls.Load() != 2 || h.meshNames.Load() != nil {
		t.Fatal("accepted previous generation")
	}
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	if calls.Load() != 3 {
		t.Fatal("failed refresh retried immediately")
	}
	publish()
	exchangeMeshDNS(t, h, q, fastdns.RcodeNoError, "10.201.0.10")
	if err := h.unpinMeshEntry(); err != nil || h.meshNames.Load() != nil {
		t.Fatal("stale table after disconnect", err)
	}
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	if calls.Load() != 4 {
		t.Fatal("retry crossed generations")
	}
}

func TestTunMeshDNSInvalidTable(t *testing.T) {
	for name, body := range map[string]string{
		"invalid JSON":  `{`,
		"missing items": `{"ttl":30}`,
		"null items":    `{"ttl":30,"items":null}`,
		"zero":          `{"ttl":0,"items":[]}`,
		"negative":      `{"ttl":-1,"items":[]}`,
		"IPv6":          strings.Replace(tunMeshDNSReply, "10.201.0.10", "::ffff:10.201.0.10", 1),
		"address":       strings.Replace(tunMeshDNSReply, "10.201.0.10", "invalid", 1),
		"duplicate":     `{"ttl":30,"items":[{"name":"nas.liner","address":"10.202.0.1"},{"name":"nas.liner","address":"10.201.0.1"}]}`,
		"reserved":      strings.Replace(tunMeshDNSReply, "nas.", "exit.", 1),
		"invalid label": strings.Replace(tunMeshDNSReply, "nas.", "n_as.", 1),
		"nested":        strings.Replace(tunMeshDNSReply, "nas.", "a.nas.", 1),
		"suffix":        strings.Replace(tunMeshDNSReply, ".liner", ".invalid", 1),
		"partial":       `{"ttl":30,"items":[{"name":"nas.liner","address":"10.201.0.1"},{}]}`,
		"oversized":     tunMeshDNSReply + strings.Repeat(" ", 4<<20),
	} {
		t.Run(name, func(t *testing.T) {
			h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) })
			exchangeMeshDNS(t, h, tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET), fastdns.RcodeServFail, "")
		})
	}
}

func TestTunMeshDNSBackoff(t *testing.T) {
	var calls atomic.Int32
	h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Location", "/other")
			w.WriteHeader(302)
			return
		}
		io.WriteString(w, `{"ttl":30,"items":[{"name":"nas.liner","address":"10.201.0.10"},{"name":"other.liner","address":"10.202.0.10"}]}`)
	})
	var buf bytes.Buffer
	prev := log.DefaultLogger
	log.DefaultLogger = log.Logger{Level: log.WarnLevel, Writer: log.IOWriter{Writer: &buf}}
	defer func() { log.DefaultLogger = prev }()
	h.Config.DisableIpv6 = true
	q := tunMeshDNSQuery("nas.liner", fastdns.TypeAAAA, fastdns.ClassINET)
	before := time.Now()
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
	if calls.Load() != 1 || h.namesRetryAt.Before(before.Add(time.Second)) || time.Until(h.namesRetryAt) > time.Second {
		t.Fatal("redirect followed or wrong backoff")
	}
	h.namesRetryAt = time.Now().Add(-time.Second)
	exchangeMeshDNS(t, h, tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET), fastdns.RcodeNoError, "10.201.0.10")
	exchangeMeshDNS(t, h, tunMeshDNSQuery("other.liner", fastdns.TypeA, fastdns.ClassINET), fastdns.RcodeNXDomain, "")
	if calls.Load() != 2 || len(h.meshNames.Load().items) != 1 {
		t.Fatal("unsafe address cached or wrong retry count")
	}
	text := buf.String()
	if strings.Count(text, "refresh failed") != 1 || !strings.Contains(text, "refresh configuration") || strings.Contains(text, netTestToken) || strings.Contains(text, "pc.liner") || strings.Contains(text, base64.StdEncoding.EncodeToString([]byte("pc.liner:"+netTestToken))) {
		t.Fatal("missing warning or leaked credential")
	}
}

func TestTunMeshDNSCancel(t *testing.T) {
	for _, mode := range []string{"timeout", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			started, stopped := make(chan struct{}), make(chan struct{})
			h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
				close(started)
				<-r.Context().Done()
				close(stopped)
			})
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			h.ctx = ctx
			if mode == "timeout" {
				h.meshClient.Timeout = 500 * time.Millisecond
			}
			q := tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET)
			done := make(chan []byte, 1)
			go func() {
				var b [512]byte
				n, err := h.exchangeTunDNS(TunRequest{}, q, b[:])
				if err != nil {
					t.Error(err)
				}
				done <- b[:n]
			}()
			select {
			case <-started:
			case <-time.After(2 * time.Second):
				t.Fatal("no names request")
			}
			if mode == "cancel" {
				cancel()
			}
			select {
			case <-stopped:
			case <-time.After(2 * time.Second):
				t.Fatal("names request not canceled")
			}
			checkTunMeshDNS(t, q, <-done, fastdns.RcodeServFail, "")
			if mode == "timeout" {
				exchangeMeshDNS(t, h, q, fastdns.RcodeServFail, "")
			}
		})
	}
}

func tunMeshDNSPipe(t *testing.T, h *TunHandler, network string) net.Conn {
	t.Helper()
	local, client := net.Pipe()
	req := TunRequest{Network: network, Port: 53, ServerAddr: netip.MustParseAddrPort("198.18.0.1:53")}
	if !h.interceptTunDNS(req.Port, req.ServerAddr.Addr()) {
		t.Fatal("DNS not intercepted")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer local.Close()
		if network == "udp" {
			h.serveUDP(req, local)
		} else {
			h.serveTCPDNS(req, local)
		}
	}()
	t.Cleanup(func() { client.Close(); <-done })
	client.SetDeadline(time.Now().Add(3 * time.Second))
	return client
}

func tunMeshDNSWrite(t *testing.T, c net.Conn, network string, q []byte) {
	t.Helper()
	if network == "tcp" {
		q = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
	}
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
}

func tunMeshDNSRead(t *testing.T, c net.Conn, network string) []byte {
	t.Helper()
	var buf [512]byte
	if network == "tcp" {
		if _, err := io.ReadFull(c, buf[:2]); err != nil {
			t.Fatal(err)
		}
		n := binary.BigEndian.Uint16(buf[:2])
		if _, err := io.ReadFull(c, buf[:n]); err != nil {
			t.Fatal(err)
		}
		return buf[:n]
	}
	n, err := c.Read(buf[:])
	if err != nil {
		t.Fatal(err)
	}
	return buf[:n]
}

func TestTunMeshDNSNoUpstream(t *testing.T) {
	h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, tunMeshDNSReply) })
	h.Config.DisableIpv6 = true
	h.Config.DisableUdp = true
	h.DnsResolver = nil
	for _, network := range []string{"udp", "tcp"} {
		c := tunMeshDNSPipe(t, h, network)
		q := tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET)
		tunMeshDNSWrite(t, c, network, q)
		checkTunMeshDNS(t, q, tunMeshDNSRead(t, c, network), fastdns.RcodeNoError, "10.201.0.10")
		for _, typ := range []fastdns.Type{fastdns.TypeA, fastdns.TypeAAAA} {
			q = tunMeshDNSQuery("example.org", typ, fastdns.ClassINET)
			tunMeshDNSWrite(t, c, network, q)
			checkTunMeshDNS(t, q, tunMeshDNSRead(t, c, network), fastdns.RcodeRefused, "")
		}
	}
	if h.interceptTunDNS(53, netip.MustParseAddr("10.201.0.10")) || h.interceptTunDNS(5353, tunMeshDefaultAddress) {
		t.Fatal("intercepted mesh target or non-DNS port")
	}
	h.DnsResolver = &DnsResolver{}
	exchangeMeshDNS(t, h, tunMeshDNSQuery("example.org", fastdns.TypeA, fastdns.ClassINET), fastdns.RcodeRefused, "")
}

func TestTunMeshDNSTarget(t *testing.T) {
	h := tunMeshDNSTestHandler(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected name lookup") })
	h.meshSelf.Store(&tunMeshSelf{pin: h.meshPin.ip.Load(), expires: time.Now().Add(time.Minute)})
	dialer := new(HTTPDialer)
	h.static.Dialer, h.static.DialerName = dialer, "net"
	q := TunRequest{Network: "tcp", Port: 53, ServerAddr: netip.MustParseAddrPort("10.201.0.10:53")}
	if h.interceptTunDNS(q.Port, q.ServerAddr.Addr()) {
		t.Fatal("intercepted mesh DNS target")
	}
	if _, d, name, ok := h.prepareDial(&q); !ok || d != dialer || name != "net" {
		t.Fatal("mesh TCP did not use net")
	}
	q.Network = "udp"
	if _, _, _, ok := h.prepareDial(&q); ok {
		t.Fatal("mesh UDP not dropped")
	}
}

// Echo only the expected query. Any .liner leak fails before a real dial.
func tunMeshDNSEcho(t *testing.T, q []byte) *DnsResolver {
	return &DnsResolver{Client: &fastdns.Client{Addr: "test:53", Dialer: tunTestDialer(func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var b [512]byte
			n, err := server.Read(b[:])
			if err != nil || !bytes.Equal(b[:n], q) {
				t.Error("unexpected query forwarded")
				return
			}
			b[2] |= 0x80
			server.Write(b[:n])
		}()
		return client, nil
	})}}
}

func TestTunMeshDNSConcurrent(t *testing.T) {
	var calls atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	h := tunMeshDNSTestHandler(t, func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			close(started)
		}
		<-release
		io.WriteString(w, tunMeshDNSReply)
	})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	other := tunMeshDNSQuery("nas.liner.example", fastdns.TypeA, fastdns.ClassINET)
	h.DnsResolver = tunMeshDNSEcho(t, other)
	q := tunMeshDNSQuery("NAS.liner", fastdns.TypeA, fastdns.ClassINET)
	udp, tcp := tunMeshDNSPipe(t, h, "udp"), tunMeshDNSPipe(t, h, "tcp")
	tunMeshDNSWrite(t, udp, "udp", q)
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("no names request")
	}
	tunMeshDNSWrite(t, tcp, "tcp", q)
	if !h.meshSelfMu.TryLock() {
		t.Fatal("names refresh acquired self lock")
	}
	h.meshSelfMu.Unlock()
	for _, network := range []string{"udp", "tcp"} {
		c := tunMeshDNSPipe(t, h, network)
		tunMeshDNSWrite(t, c, network, other)
		ans := tunMeshDNSRead(t, c, network)
		want := bytes.Clone(other)
		want[2] |= 0x80
		if !bytes.Equal(ans, want) {
			t.Fatal("ordinary query blocked or rewritten")
		}
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			var b [512]byte
			n, err := h.exchangeTunDNS(TunRequest{}, q, b[:])
			if err != nil || n != len(q)-11+16 || b[7] != 1 {
				t.Error("concurrent names lookup failed", err)
			}
		})
	}
	unblock()
	wg.Wait()
	checkTunMeshDNS(t, q, tunMeshDNSRead(t, udp, "udp"), fastdns.RcodeNoError, "10.201.0.10")
	checkTunMeshDNS(t, q, tunMeshDNSRead(t, tcp, "tcp"), fastdns.RcodeNoError, "10.201.0.10")
	if calls.Load() != 1 {
		t.Fatalf("concurrent requests: %d", calls.Load())
	}
	h.meshNamesMu.Lock()
	defer h.meshNamesMu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if h.currentMeshNames(t.Context()) == nil {
			t.Error("cache miss")
		}
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("cache read waited for mutex")
	}
}

func TestTunMeshDNSOrdinary(t *testing.T) {
	q := tunMeshDNSQuery("nas.liner", fastdns.TypeA, fastdns.ClassINET)
	h := &TunHandler{Config: TunConfig{Mesh: true}}
	if h.interceptTunDNS(53, tunMeshDefaultAddress) {
		t.Fatal("interception without entry or upstream")
	}
	h.DnsResolver = tunMeshDNSEcho(t, q)
	if !h.interceptTunDNS(53, tunMeshDefaultAddress) || h.tunDNSServer() != "test:53" {
		t.Fatal("ordinary DNS path changed")
	}
	var b [512]byte
	n, err := h.exchangeTunDNS(TunRequest{}, q, b[:])
	want := bytes.Clone(q)
	want[2] |= 0x80
	if err != nil || !bytes.Equal(b[:n], want) {
		t.Fatal("ordinary TUN did not forward .liner", err)
	}
	h.Config.DisableIpv6 = true
	q = tunMeshDNSQuery("missing.liner", fastdns.TypeAAAA, fastdns.ClassINET)
	want = bytes.Clone(q[:len(q)-11])
	want[2] |= 0x80
	want[11] = 0
	n, err = h.exchangeTunDNS(TunRequest{}, q, b[:])
	if err != nil || !bytes.Equal(b[:n], want) {
		t.Fatal("ordinary AAAA response changed", err)
	}
	mesh := tunMeshDNSTestHandler(t, func(http.ResponseWriter, *http.Request) { t.Error("unexpected names request") })
	mesh.Config.DisableIpv6 = true
	q = tunMeshDNSQuery("example.org", fastdns.TypeAAAA, fastdns.ClassINET)
	want = bytes.Clone(q[:len(q)-11])
	want[2] |= 0x80
	want[11] = 0
	n, err = mesh.exchangeTunDNS(TunRequest{}, q, b[:])
	if err != nil || !bytes.Equal(b[:n], want) {
		t.Fatal("non-mesh AAAA response changed", err)
	}
}

func BenchmarkTunMeshDNSCached(b *testing.B) {
	h := &TunHandler{meshPin: new(tunMeshPin)}
	if err := h.setupMeshSelf("https://pc.liner:"+netTestToken+"@127.0.0.1:443", nil); err != nil {
		b.Fatal(err)
	}
	ip := netip.MustParseAddr("127.0.0.1")
	h.meshPin.ip.Store(&ip)
	h.meshNames.Store(&tunMeshNames{pin: &ip, expires: time.Now().Add(time.Hour), items: map[string]netip.Addr{"nas": netip.MustParseAddr("10.201.0.10")}})
	q := tunMeshDNSQuery("NAS.Liner", fastdns.TypeA, fastdns.ClassINET)
	var buf [512]byte
	b.ReportAllocs()
	for b.Loop() {
		if n, err := h.exchangeTunDNS(TunRequest{}, q, buf[:]); err != nil || n != len(q)-11+16 {
			b.Fatal("cache miss", err)
		}
	}
}
