package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/phuslu/log"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	http3qlog "github.com/quic-go/quic-go/http3/qlog"
	"github.com/quic-go/quic-go/qlog"
)

func (h *TunnelHandler) h3tunnel(ctx context.Context, dialerName, dialerURL string) (net.Listener, error) {
	log.Info().Str("dialer_name", dialerName).Msg("connecting tunnel host")

	u, err := url.Parse(dialerURL)
	if err != nil {
		return nil, fmt.Errorf("invalid dialer %s URL: %T", dialerName, err)
	}
	if u.User == nil {
		if h.netPort != 0 {
			return nil, fmt.Errorf("no user info in dialer %s: %s", dialerName, u.Host)
		}
		return nil, fmt.Errorf("no user info in dialer %s: %s", dialerName, redactURL(dialerURL))
	}

	quicConn, tr, err := h.h3dail(ctx, u)
	if err != nil {
		return nil, err
	}
	closeConn := true
	defer func() {
		if closeConn {
			_ = quicConn.CloseWithError(0, "")
			closeHTTP3Transport(tr)
		}
	}()

	targetHost, targetPort, err := net.SplitHostPort(h.Config.RemoteListen[0])
	if err != nil {
		return nil, fmt.Errorf("invalid remote_listen addr: %s", h.Config.RemoteListen[0])
	}

	// see https://www.ietf.org/archive/id/draft-kazuho-httpbis-reverse-tunnel-00.html
	setupCtx, setupCancel := context.WithTimeout(ctx, time.Duration(cmp.Or(h.Config.DialTimeout, 10))*time.Second)
	defer setupCancel()
	reqCtx, reqCancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(reqCtx, http.MethodConnect, "https://"+u.Host, nil)
	if err != nil {
		reqCancel()
		return nil, err
	}
	req.Header.Set("location", HTTPTunnelReverseTCPPathPrefix+targetHost+"/"+targetPort+"/")
	req.Header.Set("content-type", "application/octet-stream")
	req.Header.Set("user-agent", TunnelUserAgent)
	if u.User != nil {
		req.Header.Set("authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+first(u.User.Password()))))
	}
	if u.Query().Get("websocket") == "true" {
		req.Method = http.MethodConnect
		req.Header.Set("Sec-WebSocket-Version", "13")
		req.Header.Set("Sec-WebSocket-Key", string(strconv.AppendUint(make([]byte, 0, 64), uint64(fastrandn(1<<32-1)), 10)))
	} else {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "reverse")
	}
	if header, _ := ctx.Value(DialerHTTPHeaderContextKey).(http.Header); header != nil {
		log.Debug().Object("dialer_http_header", HTTPHeaderMarshalLogObject(header)).Msg("http3 dialer set extras headers")
		for key, values := range header {
			for _, value := range values {
				req.Header.Add(key, value)
			}
		}
	}

	direct := h.netPort != 0 && targetHost != "exit.liner" && targetHost != "relay.liner"
	req.Header.Del("X-Liner-Direct")
	if direct {
		req.Header.Set("X-Liner-Direct", "1")
	}

	cc := (&http3.Transport{
		DisableCompression: false,
		EnableDatagrams:    true,
	}).NewClientConn(quicConn)

	stream, err := cc.OpenRequestStream(setupCtx)
	if err != nil {
		reqCancel()
		return nil, h.netSetupError("HTTP/3 open stream", u.Host, err)
	}
	stopRequestCancel := context.AfterFunc(setupCtx, func() {
		stream.CancelRead(0)
		stream.CancelWrite(0)
	})

	if err := stream.SendRequestHeader(req); err != nil {
		stopRequestCancel()
		reqCancel()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		if err := setupCtx.Err(); err != nil {
			return nil, err
		}
		return nil, h.netSetupError("HTTP/3 send request", u.Host, err)
	}
	_ = stream.Close()

	resp, err := stream.ReadResponse()
	if err != nil {
		stopRequestCancel()
		reqCancel()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		if err := setupCtx.Err(); err != nil {
			return nil, err
		}
		return nil, h.netSetupError("HTTP/3 read response", u.Host, err)
	}
	if !stopRequestCancel() {
		_ = resp.Body.Close()
		reqCancel()
		stream.CancelRead(0)
		stream.CancelWrite(0)
		if err := setupCtx.Err(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	}

	if h.netPort != 0 {
		if err := h.checkNetResponse(resp, u.User.Username()); err != nil {
			reqCancel()
			_ = resp.Body.Close()
			return nil, err
		}
	} else {
		log.Debug().Int("resp_statuscode", resp.StatusCode).Object("resp_header", HTTPHeaderMarshalLogObject(resp.Header)).Msg("http3dialer websocket response")

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSwitchingProtocols {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			reqCancel()
			return nil, fmt.Errorf("http3tunnel: read from %s %s error: status %d", u.Host, quicConn.RemoteAddr(), resp.StatusCode)
		}
	}

	ctx, stop := context.WithCancel(ctx)
	ln := &QuicTunnelListener{
		conn:      quicConn,
		transport: tr,
		body:      resp.Body,
		cancel:    reqCancel,
		ctx:       ctx,
		stop:      stop,
		idle: time.Duration(cmp.Or(
			h.Config.IdleTimeout,
			first(strconv.ParseInt(resp.Header.Get("x-tunnel-idletimeout"), 10, 64)),
			900,
		)) * time.Second,
	}

	if direct {
		ln.node = h
	}
	go ln.drain()

	closeConn = false
	return &TunnelListener{
		Listener: ln,
		ctx:      quicConn.Context(),
	}, nil
}

func (h *TunnelHandler) h3dail(ctx context.Context, u *url.URL) (*quic.Conn, *quic.Transport, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	const concurrency = 4
	type connerr struct {
		conn      *quic.Conn
		transport *quic.Transport
		err       error
	}

	host := cmp.Or(u.Query().Get("resolve"), u.Hostname())
	if h.netPort != 0 && h.meshPin != nil {
		var err error
		host, err = h.meshPin.host()
		if err != nil {
			return nil, nil, err
		}
	}
	hostport := net.JoinHostPort(host, cmp.Or(u.Port(), "443"))
	connc := make(chan *connerr, concurrency)
	conns := make([]*connerr, 0, concurrency)
	for range concurrency {
		go func() {
			var conn *quic.Conn
			tr, addr, err := openHTTP3Transport(hostport, h.netPort != 0, h.DnsResolver)
			if err == nil {
				conn, err = tr.Dial(ctx, addr,
					&tls.Config{
						NextProtos:         []string{"h3"},
						InsecureSkipVerify: u.Query().Get("insecure") == "true",
						ServerName:         cmp.Or(u.Hostname(), host),
					},
					&quic.Config{
						DisablePathMTUDiscovery:        false,
						EnableDatagrams:                true,
						KeepAlivePeriod:                15 * time.Second,
						MaxIdleTimeout:                 46 * time.Second,
						MaxIncomingUniStreams:          128,
						MaxIncomingStreams:             1024,
						InitialStreamReceiveWindow:     2 * 1024 * 1024,
						MaxStreamReceiveWindow:         12 * 1024 * 1024,
						InitialConnectionReceiveWindow: 8 * 1024 * 1024,
						MaxConnectionReceiveWindow:     256 * 1024 * 1024,
						Tracer:                         http3qlog.RedactHeaders(qlog.DefaultConnectionTracer, redactHeader),
						BBROptions:                     quic.BBROptions{FlexibleAppLimited: true},
					},
				)
			}
			if err != nil {
				err = h.netSetupError("QUIC dial", u.Host, err)
				log.Info().Err(err).Str("hostport", hostport).Msg("dial quic conn error")
			} else {
				select {
				case <-conn.HandshakeComplete():
					log.Info().NetAddr("remote_addr", conn.RemoteAddr()).NetAddr("local_addr", conn.LocalAddr()).Dur("conn_rtt", conn.ConnectionStats().SmoothedRTT).Msg("dial quic conn ok")
				case <-conn.Context().Done():
					err = context.Cause(conn.Context())
					if err == nil {
						err = cmp.Or(conn.Context().Err(), context.Canceled)
					}
					conn = nil
					err = h.netSetupError("QUIC handshake", u.Host, err)
					log.Info().Err(err).Str("hostport", hostport).Msg("dial quic conn handshake error")
				case <-ctx.Done():
					err = ctx.Err()
					_ = conn.CloseWithError(0, "")
					conn = nil
					log.Info().Err(err).Str("hostport", hostport).Msg("dial quic conn handshake error")
				}
			}
			if err != nil && tr != nil {
				closeHTTP3Transport(tr)
				tr = nil
			}
			connc <- &connerr{conn, tr, err}
		}()
	}
	for range concurrency {
		c := <-connc
		conns = append(conns, c)
		if c.err != nil {
			continue
		}
		timer := time.NewTimer(200 * time.Millisecond)
		defer timer.Stop()
		for range concurrency - len(conns) {
			select {
			case c := <-connc:
				conns = append(conns, c)
			case <-timer.C:
				go func(n int) {
					for range n {
						c := <-connc
						if c.conn != nil {
							c.conn.CloseWithError(0, "")
							closeHTTP3Transport(c.transport)
						}
					}
				}(concurrency - len(conns))
				goto scoring
			}
		}
		goto scoring
	}

scoring:
	slices.SortStableFunc(conns, func(c1, c2 *connerr) int {
		switch {
		case c1.err != nil && c2.err != nil:
			return 0
		case c1.err != nil:
			return 1
		case c2.err != nil:
			return -1
		default:
			return cmp.Compare(c1.conn.ConnectionStats().SmoothedRTT, c2.conn.ConnectionStats().SmoothedRTT)
		}
	})
	for _, c := range conns[1:] {
		if c.conn != nil {
			c.conn.CloseWithError(0, "")
			closeHTTP3Transport(c.transport)
		}
	}
	if c := conns[0].conn; c != nil {
		log.Info().NetAddr("remote_addr", c.RemoteAddr()).NetAddr("local_addr", c.LocalAddr()).Dur("conn_rtt", c.ConnectionStats().SmoothedRTT).Msg("dial and pick quic conn ok")
	}
	return conns[0].conn, conns[0].transport, conns[0].err
}

var _ net.Listener = (*QuicTunnelListener)(nil)

type QuicTunnelListener struct {
	conn      *quic.Conn
	transport *quic.Transport
	body      io.ReadCloser
	cancel    context.CancelFunc
	ctx       context.Context
	stop      context.CancelFunc
	once      sync.Once
	idle      time.Duration

	node      *TunnelHandler
	directMu  sync.Mutex
	direct    *quic.Listener
	work      sync.WaitGroup
	badFrames int
}

// drain drains the HTTP/3 reverse tunnel control body and closes the listener when it ends.
func (ln *QuicTunnelListener) drain() {
	if ln.body != nil {
		_, _ = io.Copy(io.Discard, ln.body)
	}
	ln.Close()
}

func (ln *QuicTunnelListener) Accept() (net.Conn, error) {
	for {
		stream, err := ln.conn.AcceptStream(ln.ctx)
		if err != nil {
			return nil, err
		}
		var b [4]byte
		if ln.idle > 0 {
			_ = stream.SetReadDeadline(time.Now().Add(ln.idle))
		}
		if _, err := io.ReadFull(stream, b[:]); err != nil {
			stream.CancelRead(0)
			_ = stream.Close()
			return nil, err
		}
		if ln.node != nil && b2s(b[:]) == HTTP3TunnelDirectFrame {
			go ln.grantDirect(stream)
			continue
		}
		if b2s(b[:]) != HTTP3TunnelOpenFrame {
			stream.CancelRead(0)
			_ = stream.Close()
			return nil, fmt.Errorf("quic reverse stream: invalid open frame %x", b)
		}
		log.Debug().NetAddr("remote_addr", ln.conn.RemoteAddr()).Int64("quic_stream_id", int64(stream.StreamID())).Msg("quic reverse stream accept conn")
		return &QuicStreamConn{
			stream: stream,
			conn:   ln.conn,
			idle:   ln.idle,
		}, nil
	}
}

func (ln *QuicTunnelListener) Addr() net.Addr {
	return ln.conn.LocalAddr()
}

func (ln *QuicTunnelListener) Close() error {
	var err error
	ln.once.Do(func() {
		ln.stop()
		if ln.cancel != nil {
			ln.cancel()
		}
		if ln.body != nil {
			_ = ln.body.Close()
		}
		if ln.conn.Context().Err() == nil {
			err = ln.conn.CloseWithError(0, "")
		}
		if ln.node != nil {
			ln.closeDirectTransport()
		} else {
			closeHTTP3Transport(ln.transport)
		}
	})
	return err
}
