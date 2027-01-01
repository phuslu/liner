package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/libp2p/go-yamux/v5"
	"github.com/phuslu/chrometls"
	"github.com/phuslu/log"
)

func (h *TunnelHandler) h1tunnel(ctx context.Context, dialerName, dialerURL string) (net.Listener, error) {
	log.Info().Str("dialer_name", dialerName).Msg("connecting tunnel host")

	ctx, cancel := context.WithTimeout(ctx, time.Duration(cmp.Or(h.Config.DialTimeout, 10))*time.Second)
	defer cancel()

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

	host, port, ech := u.Hostname(), u.Port(), []byte{}
	if h.netPort != 0 && h.meshPin != nil {
		host, err = h.meshPin.host()
		if err != nil {
			return nil, err
		}
	} else {
		if u.Query().Get("ech") == "true" {
			https, err := h.DnsResolver.Client.LookupHTTPS(ctx, host)
			if h.netPort != 0 && err != nil {
				return nil, h.netSetupError("lookup HTTPS", host, err)
			}
			log.Debug().Str("dns_server", h.DnsResolver.Client.Addr).Interface("https", https).AnErr("error", err).Msg("lookup https records")
			if len(https) == 0 && err == nil {
				err = fmt.Errorf("lookup https %v error: emtpy record", host)
			}
			if err != nil {
				if h.netPort != 0 {
					return nil, err
				}
				log.Error().Err(err).Str("tunnel_host", host).Str("tunnel_url", redactURL(dialerURL)).Msg("lookup https error")
				return nil, err
			}
			if len(https[0].ECH) > 0 {
				ech = https[0].ECH
			}
			switch {
			case len(https[0].IPv4Hint) > 0:
				host = https[0].IPv4Hint[0].String()
			case len(https[0].IPv6Hint) > 0:
				host = https[0].IPv6Hint[0].String()
			}
		}
		if resolve := u.Query().Get("resolve"); resolve != "" {
			host = resolve
		}
		if _, err := netip.ParseAddr(host); err != nil {
			ips, err := h.DnsResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, h.netSetupError("lookup", u.Host, err)
			}
			host = ips[0].String()
		}
	}
	if port == "" {
		switch u.Scheme {
		case "http", "ws":
			port = "80"
		default:
			port = "443"
		}
	}

	hostport := net.JoinHostPort(host, port)

	log.Info().Str("dialer_name", dialerName).Str("hostport", hostport).Msg("connecting tunnel hostport")
	conn, err := h.LocalDialer.DialContext(ctx, "tcp", hostport)
	if err != nil {
		err = h.netSetupError("dial", hostport, err)
		log.Error().Err(err).Str("tunnel_host", hostport).Msg("connect tunnel host error")
		return nil, err
	}

	if tc, ok := conn.(*net.TCPConn); ok {
		config := net.KeepAliveConfig{
			Enable:   true,
			Idle:     15 * time.Second,
			Interval: 15 * time.Second,
			Count:    3,
		}
		err := tc.SetKeepAliveConfig(config)
		log.DefaultLogger.Err(err).Str("tunnel_host", hostport).Any("keepalive_config", config).Msg("set tunnel host keepalive")
		if rate, _ := strconv.ParseUint(u.Query().Get("brutal_rate"), 10, 64); rate > 0 {
			err := (&ConnOps{TCPConn: tc}).SetTcpCongestion("brutal", uint64(rate), uint32(20))
			log.DefaultLogger.Err(err).Str("tunnel_host", hostport).Uint64("tunnel_brutal_rate", rate).Msg("set tunnel brutal rate")
		} else if h.Config.SpeedLimit > 0 {
			err := (&ConnOps{TCPConn: tc}).SetTcpMaxPacingRate(int(h.Config.SpeedLimit))
			log.DefaultLogger.Err(err).Str("tunnel_host", hostport).Any("tunnel_speedlimit", h.Config.SpeedLimit).Msg("set tunnel speedlimit")
		}
	}

	switch u.Scheme {
	case "https", "wss":
		tlsConfig := &chrometls.Config{
			NextProtos:         []string{"http/1.1"},
			InsecureSkipVerify: u.Query().Get("insecure") == "true",
			ServerName:         u.Hostname(),
		}
		if len(ech) > 0 {
			tlsConfig.TLS13Only = true
			tlsConfig.ECHConfigList = ech
		}
		tlsConn, err := h.tlsDialer.Client(conn, tlsConfig)
		if err != nil {
			_ = conn.Close()
			err = h.netSetupError("TLS client", hostport, err)
			log.Error().Err(err).Str("tunnel_host", hostport).Msg("handshake tunnel host error")
			return nil, err
		}
		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			_ = tlsConn.Close()
			err = h.netSetupError("TLS handshake", hostport, err)
			log.Error().Err(err).Str("tunnel_host", hostport).Msg("handshake tunnel host error")
			return nil, err
		}
		conn = tlsConn
	}

	targetHost, targetPort, err := net.SplitHostPort(h.Config.RemoteListen[0])
	if err != nil {
		return nil, fmt.Errorf("invalid remote_listen addr: %s", h.Config.RemoteListen[0])
	}

	// see https://www.ietf.org/archive/id/draft-kazuho-httpbis-reverse-tunnel-00.html
	buf := AppendableBytes(make([]byte, 0, 2048))
	buf = buf.Str("GET ").Str(HTTPWellknownBase64PathPrefix).Base64(s2b(HTTPTunnelReverseTCPPathPrefix + targetHost + "/" + targetPort + "/")).Str(" HTTP/1.1\r\n")
	buf = buf.Str("host: ").Str(u.Hostname()).Str("\r\n")
	buf = buf.Str("authorization: ")
	authStart := len(buf)
	buf = buf.Str("Basic ").Base64(AppendableBytes(make([]byte, 0, 128)).Str(u.User.Username()).Byte(':').Str(first(u.User.Password())))
	authEnd := len(buf)
	buf = buf.Str("\r\n")
	buf = buf.Str("user-agent: ").Str(TunnelUserAgent).Str("\r\n")
	switch u.Scheme {
	case "ws", "wss":
		buf = buf.Str("connection: Upgrade\r\n")
		buf = buf.Str("upgrade: websocket\r\n")
		buf = buf.Str("sec-websocket-version: 13\r\n")
		buf = buf.Str("sec-websocket-key: ").Base64(strconv.AppendUint(make([]byte, 0, 64), uint64(fastrandn(1<<32-1)), 10)).Str("\r\n")
	default:
		buf = buf.Str("connection: Upgrade\r\n")
		buf = buf.Str("upgrade: reverse\r\n")
	}
	if h.netPort != 0 && targetHost == "relay.liner" {
		buf = buf.Str("x-liner-relay-session: ").Str(h.relaySession).Str("\r\n")
	}
	buf = buf.Str("\r\n")

	if h.netPort != 0 {
		log.Info().NetAddr("tunnel_conn_addr", conn.RemoteAddr()).Msg("send tunnel request")
	} else if e := log.Info(); e.Enabled() {
		request := make([]byte, 0, len(buf)+len("[redacted]"))
		request = append(request, buf[:authStart]...)
		request = append(request, "[redacted]"...)
		request = append(request, buf[authEnd:]...)
		e.NetAddr("tunnel_conn_addr", conn.RemoteAddr()).Bytes("request_body", request).Msg("send tunnel request")
	}

	conn.SetDeadline(time.Now().Add(time.Duration(cmp.Or(h.Config.DialTimeout, 10)) * time.Second))
	defer conn.SetDeadline(time.Time{})

	var established bool
	if h.netPort != 0 {
		defer func() {
			if !established {
				_ = conn.Close()
			}
		}()
	}
	_, err = conn.Write(buf)
	if err != nil {
		return nil, h.netSetupError("write request", hostport, err)
	}

	// see https://github.com/golang/go/issues/5373
	const maxNetHeaderBytes = 16 << 10
	buf = buf[:cap(buf)]
	if h.netPort != 0 && len(buf) > maxNetHeaderBytes {
		buf = buf[:maxNetHeaderBytes:maxNetHeaderBytes]
	}
	for i := range buf {
		buf[i] = 0
	}

	b := buf
	total := 0

	for {
		n, err := conn.Read(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, h.netSetupError("read response", hostport, err)
		}
		total += n
		buf = buf[n:]

		if i := bytes.Index(b, CRLFCRLF); i > 0 {
			if i+4 < total {
				conn = &ConnWithData{conn, b[i+4 : total]}
			}
			break
		}
		if h.netPort != 0 && len(buf) == 0 {
			if total >= maxNetHeaderBytes {
				return nil, &tunnelStatusError{status: http.StatusBadRequest}
			}
			next := make(AppendableBytes, min(2*total, maxNetHeaderBytes))
			copy(next, b)
			b = next
			buf = b[total:]
		}
	}

	b = bytes.TrimRight(b, "\x00")
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), nil)
	if err != nil {
		return nil, fmt.Errorf("tunnel: failed to read remote %s via %s response: %T", h.Config.RemoteListen[0], conn.RemoteAddr().String(), err)
	}
	if h.netPort != 0 {
		if err := h.checkNetResponse(resp, u.User.Username()); err != nil {
			return nil, err
		}
	} else if resp.StatusCode >= http.StatusBadRequest {
		return nil, fmt.Errorf("tunnel: failed to tunnel remote %s via %s: status %d", h.Config.RemoteListen[0], conn.RemoteAddr().String(), resp.StatusCode)
	}

	if !h.Config.DisableKeepalive {
		conn = &IdleTimeoutConn{
			Conn: conn,
			IdleTimeout: time.Duration(cmp.Or(
				h.Config.IdleTimeout,
				first(strconv.ParseInt(resp.Header.Get("x-tunnel-idletimeout"), 10, 64)),
				900,
			)) * time.Second,
		}
	}

	session, err := yamux.Server(conn, &yamux.Config{
		AcceptBacklog:           256,
		PingBacklog:             32,
		EnableKeepAlive:         true,
		KeepAliveInterval:       30 * time.Second,
		MeasureRTTInterval:      30 * time.Second,
		ConnectionWriteTimeout:  10 * time.Second,
		MaxIncomingStreams:      1000,
		InitialStreamWindowSize: 256 * 1024,
		MaxStreamWindowSize:     16 * 1024 * 1024,
		LogOutput:               SlogWriter{Logger: log.DefaultLogger.Slog()},
		ReadBufSize:             4096,
		MaxMessageSize:          64 * 1024,
		WriteCoalesceDelay:      100 * time.Microsecond,
	}, nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tunnel: open mux server on remote %s: %w", h.Config.RemoteListen[0], err)
	}

	established = true
	return &TunnelListener{
		Listener: session,
		closer:   conn,
		ctx:      nil,
	}, nil
}
