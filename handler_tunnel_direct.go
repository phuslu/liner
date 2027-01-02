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
	parent  string
	expires time.Time
	timer   *time.Timer
	conns   map[*quic.Conn]struct{}
}

func (g *tunnelDirectGrant) logPeer(e *log.Entry) *log.Entry {
	if g.parent != "" {
		return e.Str("relay_device", g.name).Str("parent", g.parent)
	}
	return e.Str("device", g.name)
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

func (h *TunnelHandler) authorizeDirect(ctx context.Context, in netDirectGrant, received time.Time) (*tunnelDirectGrant, error) {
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
	until := received.Add(time.Duration(min(in.ExpiresIn, netDirectTTL)) * time.Second)
	if !now.Before(until) {
		return nil, context.DeadlineExceeded
	}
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
	g := &tunnelDirectGrant{name: in.Name, parent: in.Parent, expires: until, conns: make(map[*quic.Conn]struct{})}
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
			g.logPeer(log.Info()).Uint16("port", h.netPort).NetIPAddrPort("remote_addr", AddrPortFromNetAddr(conn.RemoteAddr())).Msg("tunnel direct connected")
			context.AfterFunc(conn.Context(), func() {
				defer ln.work.Done()
				h.directMu.Lock()
				delete(g.conns, conn)
				h.directMu.Unlock()
				g.logPeer(log.Info()).Uint16("port", h.netPort).NetIPAddrPort("remote_addr", AddrPortFromNetAddr(conn.RemoteAddr())).Type("reason", context.Cause(conn.Context())).Msg("tunnel direct disconnected")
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
		go func() {
			c := &directStreamConn{QuicStreamConn: &QuicStreamConn{stream: stream, conn: conn, idle: idle}}
			_ = stream.SetReadDeadline(time.Now().Add(5 * time.Second))
			var b [4]byte
			if _, err := io.ReadFull(stream, b[:]); err != nil || string(b[:]) != HTTP3TunnelOpenFrame {
				c.reset(net.ErrClosed)
				g.logPeer(log.Warn()).Msg("invalid or incomplete direct open frame")
				return
			}
			h.directMu.Lock()
			valid := !h.directStopping.Load() && time.Now().Before(g.expires)
			h.directMu.Unlock()
			if !valid {
				c.reset(net.ErrClosed)
				g.logPeer(log.Warn()).Msg("expired direct stream grant")
				return
			}
			_ = stream.SetReadDeadline(time.Time{})
			forward := TunnelHandler{
				Config:          h.Config,
				MemoryListeners: h.MemoryListeners,
				LocalDialer:     directLocalDialer{h.LocalDialer, c},
			}
			forward.handle(stream.Context(), c, h.Config.ProxyPass)
			if !c.tcp {
				_ = c.confirm()
			}
		}()
	}
}

// Let handle alone select the memory listener or TCP. On TCP, confirm
// before either copy can observe EOF and close the stream.
type directLocalDialer struct {
	dialer Dialer
	c      *directStreamConn
}

func (d directLocalDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	d.c.tcp = true
	conn, err := d.dialer.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if err := d.c.confirm(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// A memory service can start using the stream before SendConn returns.
// Its first operation and the return from handle share one confirmation.
type directStreamConn struct {
	*QuicStreamConn
	tcp  bool // Set only by DialContext, before the stream is shared.
	once sync.Once
	err  error
}

func (c *directStreamConn) reset(err error) {
	c.err = err
	c.stream.CancelRead(0)
	c.stream.CancelWrite(0)
}

func (c *directStreamConn) confirm() error {
	c.once.Do(func() {
		if _, err := c.QuicStreamConn.Write([]byte{0}); err != nil {
			c.reset(err)
		}
	})
	return c.err
}

func (c *directStreamConn) Read(b []byte) (int, error) {
	if err := c.confirm(); err != nil {
		return 0, err
	}
	return c.QuicStreamConn.Read(b)
}

func (c *directStreamConn) Write(b []byte) (int, error) {
	if err := c.confirm(); err != nil {
		return 0, err
	}
	return c.QuicStreamConn.Write(b)
}

func (c *directStreamConn) SetDeadline(t time.Time) error {
	if err := c.confirm(); err != nil {
		return err
	}
	return c.QuicStreamConn.SetDeadline(t)
}

func (c *directStreamConn) SetReadDeadline(t time.Time) error {
	if err := c.confirm(); err != nil {
		return err
	}
	return c.QuicStreamConn.SetReadDeadline(t)
}

func (c *directStreamConn) SetWriteDeadline(t time.Time) error {
	if err := c.confirm(); err != nil {
		return err
	}
	return c.QuicStreamConn.SetWriteDeadline(t)
}

func (c *directStreamConn) Close() error {
	if c.tcp {
		c.once.Do(func() { c.reset(net.ErrClosed) }) // Dial failed before confirmation.
	} else {
		_ = c.confirm()
	}
	if c.err != nil {
		return nil
	}
	return c.QuicStreamConn.Close()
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
	received := time.Now()
	var in netDirectGrant
	if len(data) > netDirectMaxSize || decodeConsole(bytes.NewReader(data), &in) != nil ||
		!validNetDeviceName(in.Name) || in.ExpiresIn <= 0 || len(in.Addrs) == 0 {
		invalid("invalid direct grant")
		return
	}
	if !in.validCandidates() {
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
	// STOP_SENDING cancels the control stream even if its request FIN
	// arrived before the parent canceled. Setup time is part of the TTL.
	if ln.ctx.Err() != nil {
		fail("tunnel closed")
		return
	}
	g, err := h.authorizeDirect(stream.Context(), in, received)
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
					g.logPeer(log.Debug()).Msg("no safe direct route")
				}
				continue
			}
			if stopped() {
				return
			}
			if _, err := ln.transport.WriteTo([]byte{0}, net.UDPAddrFromAddrPort(ap)); err != nil {
				g.logPeer(log.Warn()).Type("reason", err).Msg("direct probe failed")
			}
		}
	}
}
