package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go"
)

// One grant per client certificate per service, shared by all generations
// of the tunnel. Only directMu protects the grant and its connections.
type tunnelDirectGrant struct {
	name    string
	expires time.Time
	timer   *time.Timer
	conns   map[*quic.Conn]struct{}
}

func directFingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

func (h *TunnelHandler) directConfig() (*tls.Config, error) {
	h.directMu.Lock()
	defer h.directMu.Unlock()
	if h.directStopping.Load() {
		return nil, net.ErrClosed
	}
	if h.directTLS != nil {
		return h.directTLS, nil
	}
	cfg, err := GenerateTLSConfig()
	if err != nil {
		return nil, err
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"liner-direct"}
	cfg.ClientAuth = tls.RequireAnyClientCert
	cfg.SessionTicketsDisabled = true
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.DidResume || cs.NegotiatedProtocol != "liner-direct" || len(cs.PeerCertificates) == 0 {
			return errors.New("invalid direct handshake")
		}
		fp := directFingerprint(cs.PeerCertificates[0].Raw)
		h.directMu.Lock()
		var grant *tunnelDirectGrant
		for key, g := range h.directGrants {
			if subtle.ConstantTimeCompare([]byte(fp), []byte(key)) == 1 {
				grant = g
			}
		}
		ok := !h.directStopping.Load() && grant != nil && time.Now().Before(grant.expires)
		h.directMu.Unlock()
		if !ok {
			log.Warn().Str("fingerprint", fp).Msg("missing or expired direct grant")
			return errors.New("unauthorized")
		}
		return nil
	}
	h.directTLS = cfg
	return cfg, nil
}

func (h *TunnelHandler) authorizeDirect(ctx context.Context, in netDirectGrant) (*tunnelDirectGrant, error) {
	h.directMu.Lock()
	defer h.directMu.Unlock()
	if h.directStopping.Load() {
		return nil, net.ErrClosed
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if h.directGrants == nil {
		h.directGrants = make(map[string]*tunnelDirectGrant)
	}
	now := time.Now()
	until := now.Add(time.Duration(min(in.ExpiresIn, netDirectTTL)) * time.Second)
	fp := in.Fingerprint
	if g := h.directGrants[fp]; g != nil && now.Before(g.expires) {
		if g.name != in.Name {
			return nil, errors.New("direct device changed")
		}
		if until.After(g.expires) {
			g.expires = until
			g.timer.Reset(time.Until(until))
		}
		return g, nil
	}
	// Don't let a delayed timer revive an old connection on a new grant.
	for key, g := range h.directGrants {
		if !now.Before(g.expires) {
			h.removeDirect(key, g)
		}
	}
	if len(h.directGrants) >= 1024 {
		return nil, errors.New("direct grant limit reached")
	}
	g := &tunnelDirectGrant{name: in.Name, expires: until, conns: make(map[*quic.Conn]struct{})}
	h.directGrants[fp] = g
	g.timer = time.AfterFunc(time.Until(until), func() {
		h.directMu.Lock()
		defer h.directMu.Unlock()
		if h.directGrants[fp] == g && !time.Now().Before(g.expires) {
			h.removeDirect(fp, g)
		}
	})
	return g, nil
}

// Caller holds directMu. Never wait on QUIC while holding the grant lock.
func (h *TunnelHandler) removeDirect(fp string, g *tunnelDirectGrant) {
	delete(h.directGrants, fp)
	g.expires = time.Time{}
	g.timer.Stop()
	for conn := range g.conns {
		h.directWG.Go(func() { _ = conn.CloseWithError(0, "") })
	}
}

// Only QUIC shutdown belongs to the process exit budget. Control streams
// and probes are canceled by ln.Close, not joined here.
func (h *TunnelHandler) stopDirect() {
	h.directStopping.Store(true)
	timeout := time.NewTimer(500 * time.Millisecond)
	defer timeout.Stop()
	done := make(chan struct{})
	go func() {
		h.directMu.Lock()
		for fp, g := range h.directGrants {
			h.removeDirect(fp, g)
		}
		h.directMu.Unlock()
		h.directWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-timeout.C:
		log.Warn().Uint16("port", h.netPort).Msg("tunnel direct shutdown timeout")
	}
}

func (ln *QuicTunnelListener) closeDirectTransport() {
	ln.directMu.Lock()
	listener := ln.direct
	ln.directMu.Unlock()
	if listener == nil {
		closeHTTP3Transport(ln.transport)
		return
	}
	// Listener.Close rejects handshakes but keeps accepted connections.
	// Retire this socket independently of the next registration.
	ln.node.directWG.Go(func() {
		_ = listener.Close()
		ln.work.Wait()
		closeHTTP3Transport(ln.transport)
	})
}

func (ln *QuicTunnelListener) listenDirect(cfg *tls.Config) error {
	ln.directMu.Lock()
	defer ln.directMu.Unlock()
	if ln.ctx.Err() != nil || ln.node.directStopping.Load() {
		return net.ErrClosed
	}
	if ln.direct != nil {
		return nil
	}
	listener, err := ln.transport.Listen(cfg, &quic.Config{
		Allow0RTT:                  false,
		MaxIncomingUniStreams:      -1,
		MaxIdleTimeout:             46 * time.Second,
		MaxIncomingStreams:         200,
		MaxStreamReceiveWindow:     12 * 1024 * 1024,
		MaxConnectionReceiveWindow: 100 * 1024 * 1024,
		BBROptions:                 quic.BBROptions{FlexibleAppLimited: true},
	})
	if err != nil {
		return err
	}
	ln.direct = listener
	ln.work.Go(func() {
		for {
			// Drain the accept queue even when the tunnel goes away.
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			h := ln.node
			fp := directFingerprint(conn.ConnectionState().TLS.PeerCertificates[0].Raw)
			h.directMu.Lock()
			g := h.directGrants[fp]
			if h.directStopping.Load() || ln.ctx.Err() != nil || g == nil || !time.Now().Before(g.expires) {
				h.directMu.Unlock()
				conn.CloseWithError(0, "")
				continue
			}
			g.conns[conn] = struct{}{}
			h.directMu.Unlock()
			// The transport must outlive CONNECTION_CLOSE, not the copies to proxy_pass.
			ln.work.Add(1)
			log.Info().Str("device", g.name).Uint16("port", h.netPort).Msg("tunnel direct connected")
			context.AfterFunc(conn.Context(), func() {
				defer ln.work.Done()
				h.directMu.Lock()
				delete(g.conns, conn)
				h.directMu.Unlock()
				log.Info().Str("device", g.name).Uint16("port", h.netPort).Type("reason", context.Cause(conn.Context())).Msg("tunnel direct disconnected")
			})
			go h.serveDirect(conn, g, ln.idle)
		}
	})
	return nil
}

func (h *TunnelHandler) serveDirect(conn *quic.Conn, g *tunnelDirectGrant, idle time.Duration) {
	for {
		stream, err := conn.AcceptStream(conn.Context())
		if err != nil || h.directStopping.Load() {
			return
		}
		c := &netQuicStreamConn{conn: conn, stream: stream, setup: true, idle: idle}
		go h.handleDirect(c, g)
	}
}

func (h *TunnelHandler) handleDirect(c *netQuicStreamConn, g *tunnelDirectGrant) {
	fields := log.NewContext(nil).Bool("direct", true).Str("device", g.name).Value()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [4]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != HTTP3TunnelOpenFrame {
		c.abort()
		log.Warn().Context(fields).Msg("invalid or incomplete direct open frame")
		return
	}
	h.directMu.Lock()
	valid := !h.directStopping.Load() && time.Now().Before(g.expires)
	h.directMu.Unlock()
	if !valid {
		c.abort()
		log.Warn().Context(fields).Msg("expired direct stream grant")
		return
	}
	_ = c.SetReadDeadline(time.Time{})
	laddr := h.Config.ProxyPass
	if h.MemoryListeners != nil {
		if ml, ok := h.MemoryListeners.Load(laddr); ok && ml != nil {
			// Block server-first protocols until the handoff succeeds and the ACK is written.
			mc := &directMemoryConn{netQuicStreamConn: c, ready: make(chan struct{})}
			defer close(mc.ready)
			log.Info().Context(fields).NetAddr("remote_host", c.RemoteAddr()).NetAddr("local_addr", ml.Addr()).Msg("tunnel handler memory listener local addr")
			if err := ml.SendConn(mc); err != nil {
				c.abort()
				log.Warn().Context(fields).Err(err).NetAddr("remote_host", c.RemoteAddr()).Msg("tunnel handler memory listener send conn error")
				return
			}
			confirmDirect(c, fields)
			return
		}
	}
	raddr := AddrPortFromNetAddr(c.RemoteAddr())
	ctx := context.WithValue(c.stream.Context(), DialerHTTPHeaderContextKey, http.Header{"X-Forwarded-For": {raddr.Addr().String()}})
	if h.Config.DialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(h.Config.DialTimeout)*time.Second)
		defer cancel()
	}
	log.Info().Context(fields).NetIPAddrPort("remote_addr", raddr).Str("local_addr", laddr).Msg("tunnel handler connect local addr")
	local, err := h.LocalDialer.DialContext(ctx, "tcp", laddr)
	if err != nil {
		c.abort()
		log.Error().Context(fields).Err(h.netSetupError("dial", laddr, err)).Msgf("Fail to dial %v", laddr)
		return
	}
	defer local.Close()
	if !confirmDirect(c, fields) {
		return
	}
	defer c.Close()
	// Both copies can be blocked in local I/O when QUIC closes.
	defer context.AfterFunc(c.conn.Context(), func() { _ = local.Close() })()
	copyStream := func(dst, src net.Conn) {
		_, err := io.Copy(dst, src)
		if err == nil {
			if cw, ok := dst.(interface{ CloseWrite() error }); ok && cw.CloseWrite() == nil {
				return
			}
		} else if !errors.Is(err, net.ErrClosed) {
			log.Error().Context(fields).Err(h.netSetupError("copy", laddr, err)).NetAddr("src_addr", src.RemoteAddr()).NetAddr("dest_addr", dst.RemoteAddr()).Msg("tunnel forwarding error")
		}
		local.Close()
		c.abort()
	}
	done := make(chan struct{})
	go func() { defer close(done); copyStream(c, local) }()
	copyStream(local, c)
	<-done
}

func confirmDirect(c *netQuicStreamConn, fields log.Context) bool {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0}); err != nil {
		c.abort()
		log.Warn().Context(fields).Type("reason", err).Msg("direct confirmation failed")
		return false
	}
	_ = c.SetWriteDeadline(time.Time{})
	c.setup = false
	return true
}

type directMemoryConn struct {
	*netQuicStreamConn
	ready chan struct{}

	mu                          sync.Mutex
	readDeadline, writeDeadline bool
}

// The service owns explicit deadlines after the ACK. The embedded touch
// resets both halves; refresh only the halves still using the tunnel idle.
func (c *directMemoryConn) touch() {
	<-c.ready
	if c.idle <= 0 {
		return
	}
	now := time.Now()
	if now.Unix() <= c.deadline.Load() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if now.Unix() <= c.deadline.Load() {
		return
	}
	c.deadline.Store(now.Unix())
	if !c.readDeadline {
		_ = c.stream.SetReadDeadline(now.Add(c.idle))
	}
	if !c.writeDeadline {
		_ = c.stream.SetWriteDeadline(now.Add(c.idle))
	}
}

func (c *directMemoryConn) Read(b []byte) (int, error) {
	c.touch()
	return c.stream.Read(b)
}
func (c *directMemoryConn) Write(b []byte) (int, error) {
	c.touch()
	return c.stream.Write(b)
}
func (c *directMemoryConn) Close() error      { <-c.ready; return c.netQuicStreamConn.Close() }
func (c *directMemoryConn) CloseWrite() error { <-c.ready; return c.netQuicStreamConn.CloseWrite() }

// Clearing a service deadline must also wake pending I/O with the idle
// deadline. There may be no next touch, or it may be in the same second.
func (c *directMemoryConn) effectiveDeadline(t time.Time) time.Time {
	if t.IsZero() && c.idle > 0 {
		return time.Now().Add(c.idle)
	}
	return t
}

func (c *directMemoryConn) SetDeadline(t time.Time) error {
	<-c.ready
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline, c.writeDeadline = !t.IsZero(), !t.IsZero()
	return c.stream.SetDeadline(c.effectiveDeadline(t))
}

func (c *directMemoryConn) SetReadDeadline(t time.Time) error {
	<-c.ready
	c.mu.Lock()
	defer c.mu.Unlock()
	c.readDeadline = !t.IsZero()
	return c.stream.SetReadDeadline(c.effectiveDeadline(t))
}

func (c *directMemoryConn) SetWriteDeadline(t time.Time) error {
	<-c.ready
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writeDeadline = !t.IsZero()
	return c.stream.SetWriteDeadline(c.effectiveDeadline(t))
}

// Count malformed frames per trusted entry session. Log the first and
// powers of two so a broken peer can't flood the log.
func (ln *QuicTunnelListener) badDirectFrame(reason string) {
	ln.directMu.Lock()
	ln.badFrames++
	n := ln.badFrames
	ln.directMu.Unlock()
	if n&(n-1) == 0 {
		log.Warn().Int("count", n).Str("reason", reason).Msg("tunnel direct control failed")
	}
}

func (ln *QuicTunnelListener) grantDirect(stream *quic.Stream) {
	c := &netQuicStreamConn{stream: stream, conn: ln.conn, setup: true}
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	invalid := func(reason string) {
		c.abort()
		ln.badDirectFrame(reason)
	}
	data, err := io.ReadAll(io.LimitReader(c, netDirectMaxSize+1))
	if err != nil {
		invalid("control read failed or timed out")
		return
	}
	var in netDirectGrant
	if len(data) > netDirectMaxSize || decodeConsole(bytes.NewReader(data), &in) != nil ||
		!validNetDeviceName(in.Name) || in.ExpiresIn <= 0 || len(in.Addrs) == 0 {
		invalid("invalid direct grant")
		return
	}
	// D2 prepends the observed endpoint to at most eight self-reported ones.
	peer := netDirectPeer{Fingerprint: in.Fingerprint, Addrs: in.Addrs[1:]}
	observed, err := netip.ParseAddrPort(in.Addrs[0])
	ip := observed.Addr()
	if !peer.valid() || err != nil || observed.Port() == 0 || ip.Zone() != "" || ip.Is4In6() || !ip.IsGlobalUnicast() && !ip.IsLoopback() {
		invalid("invalid direct peer")
		return
	}
	peer.candidates(observed)
	if !slices.Equal(peer.Addrs, in.Addrs) {
		invalid("invalid direct candidates")
		return
	}
	fail := func(reason string) {
		c.abort()
		log.Warn().Str("reason", reason).Msg("tunnel direct control failed")
	}
	h := ln.node
	cfg, err := h.directConfig()
	if err != nil {
		fail("certificate generation failed")
		return
	}
	if err = ln.listenDirect(cfg); err != nil {
		fail("direct listener failed")
		return
	}
	port := AddrPortFromNetAddr(ln.Addr()).Port()
	out := netDirectPeer{Fingerprint: directFingerprint(cfg.Certificates[0].Certificate[0]), Addrs: directAddresses(port)}
	g, err := h.authorizeDirect(ln.ctx, in)
	if err != nil {
		fail(err.Error())
		return
	}
	if json.NewEncoder(c).Encode(out) != nil || c.CloseWrite() != nil {
		fail("control response failed")
		return
	}
	ln.punchDirect(g, in.Addrs)
}

func directInterface(ifi net.Interface, primary bool) bool {
	return ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagLoopback == 0 && directPlatformInterface(ifi, primary)
}

// Keep the Windows classification independent of IP Helper for tests on other OSes.
func windowsDirectInternal(name string) bool {
	switch name {
	case "vEthernet (WSL)", "vEthernet (WSL (Hyper-V firewall))", "vEthernet (Default Switch)", "vEthernet (nat)", "vEthernet (DockerNAT)":
		return true
	}
	return strings.HasPrefix(name, "VMware Network Adapter VMnet") || strings.HasPrefix(name, "VirtualBox Host-Only")
}

func windowsDirectType(flags net.Flags, primary bool, kind, access uint32) bool {
	const (
		ppp          = 23 // IF_TYPE_PPP
		propVirtual  = 53 // Wintun: IF_TYPE_PROP_VIRTUAL
		pointToPoint = 3  // NET_IF_ACCESS_POINT_TO_POINT
	)
	if kind == ppp {
		return primary
	}
	return kind != propVirtual && access != pointToPoint && flags&net.FlagPointToPoint == 0
}

func directDefaults() (netip.Addr, netip.Addr) {
	v4, _ := GetPreferedLocalIP("1.1.1.1")
	v6, _ := GetPreferedLocalIP("2606:4700:4700::1111")
	return v4, v6
}

func directInterfaceIPs(ifi net.Interface) (ips []netip.Addr) {
	addrs, _ := ifi.Addrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			ips = append(ips, p.Addr().Unmap())
		}
	}
	return ips
}

func directAddresses(port uint16) []string {
	// Connected UDP sockets only consult the routing table. Prefer the
	// system-selected source, then other addresses on the same interfaces.
	v4, v6 := directDefaults()
	var preferred, other []netip.Addr
	ifis, err := net.Interfaces()
	if err != nil {
		log.Warn().Type("reason", err).Msg("direct interfaces unavailable")
		return []string{}
	}
	for _, ifi := range ifis {
		local := directInterfaceIPs(ifi)
		primary := slices.Contains(local, v4) || slices.Contains(local, v6)
		if !directInterface(ifi, primary) {
			continue
		}
		if primary {
			preferred = append(preferred, local...)
		} else {
			other = append(other, local...)
		}
	}
	return directCandidates(port, v4, v6, preferred, other)
}

func directCandidates(port uint16, v4, v6 netip.Addr, preferred, other []netip.Addr) []string {
	addrs := make([]string, 0, 8)
	global := 0
	for _, ips := range [][]netip.Addr{{v4, v6}, preferred, other} {
		for _, ip := range ips {
			// A default route can itself be a TUN.
			if (ip == v4 || ip == v6) && !slices.Contains(preferred, ip) {
				continue
			}
			addr := netip.AddrPortFrom(ip, port).String()
			if slices.Contains(addrs, addr) {
				continue
			}
			if !ip.IsPrivate() {
				if global >= 2 || !publicIPv6.Contains(ip) || netDirectTeredo.Contains(ip) || netDirect6to4.Contains(ip) {
					continue
				}
				global++
			}
			addrs = append(addrs, addr)
			if len(addrs) == 8 {
				return addrs
			}
		}
	}
	return addrs
}

func directRoute(target netip.AddrPort) bool {
	probe, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		return false
	}
	src := AddrPortFromNetAddr(probe.LocalAddr()).Addr()
	probe.Close()
	name, err := GetNetInterfaceByLocalIP(src)
	if err != nil {
		return false
	}
	ifi, err := net.InterfaceByName(name)
	if err != nil {
		return false
	}
	v4, v6 := directDefaults()
	ips := directInterfaceIPs(*ifi)
	return directInterface(*ifi, slices.Contains(ips, v4) || slices.Contains(ips, v6))
}

func (ln *QuicTunnelListener) punchDirect(g *tunnelDirectGrant, addrs []string) {
	stopped := func() bool {
		h := ln.node
		h.directMu.Lock()
		defer h.directMu.Unlock()
		return h.directStopping.Load() || len(g.conns) != 0 || !time.Now().Before(g.expires) || ln.ctx.Err() != nil
	}
	// Four rounds, at most 4*(1+8) small non-QUIC datagrams per grant.
	for round := range 4 {
		if round > 0 {
			select {
			case <-ln.ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
		for _, addr := range addrs {
			if stopped() {
				return
			}
			ap, _ := netip.ParseAddrPort(addr)
			if !directRoute(ap) {
				if round == 0 {
					log.Debug().Str("device", g.name).Msg("no safe direct route")
				}
				continue
			}
			if stopped() {
				return
			}
			if _, err := ln.transport.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(ap)); err != nil {
				log.Warn().Str("device", g.name).Type("reason", err).Msg("direct probe failed")
			}
		}
	}
}
