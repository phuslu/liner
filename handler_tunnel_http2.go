package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"time"

	"github.com/libp2p/go-yamux/v5"
	"github.com/phuslu/chrometls"
	"github.com/phuslu/chrometls/http2"
	"github.com/phuslu/log"
	"github.com/smallnest/ringbuffer"
)

func (h *TunnelHandler) h2tunnel(ctx context.Context, dialerName, dialerURL string) (net.Listener, error) {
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

	transport := &http2.Transport{
		MaxReadFrameSize:   1024 * 1024, // 1MB read frame, https://github.com/golang/go/issues/47840
		IdleConnTimeout:    90 * time.Second,
		DisableCompression: false,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			hostport := net.JoinHostPort(cmp.Or(u.Query().Get("resolve"), u.Hostname()), cmp.Or(u.Port(), "443"))
			dialer := h.LocalDialer
			if md := MemoryDialerOf(ctx, network, hostport); md != nil {
				dialer = md
			}
			if dialer == nil {
				dialer = &net.Dialer{}
			}
			conn, err := dialer.DialContext(ctx, "tcp", hostport)
			if err != nil {
				return nil, err
			}

			if tc, _ := conn.(*net.TCPConn); tc != nil {
				if rate, _ := strconv.ParseUint(u.Query().Get("brutal_rate"), 10, 64); rate > 0 {
					err := (&ConnOps{TCPConn: tc}).SetTcpCongestion("brutal", uint64(rate), uint32(20))
					log.DefaultLogger.Err(err).Str("tunnel_proxy_pass", h.Config.ProxyPass).Str("tunnel_dialer_name", h.Config.Dialer).Uint64("tunnel_brutal_rate", rate).Msg("set tunnel brutal rate")
				} else if h.Config.SpeedLimit > 0 {
					err := (&ConnOps{TCPConn: tc}).SetTcpMaxPacingRate(int(h.Config.SpeedLimit))
					log.DefaultLogger.Err(err).Str("tunnel_proxy_pass", h.Config.ProxyPass).Str("tunnel_dialer_name", h.Config.Dialer).Int64("tunnel_speedlimit", h.Config.SpeedLimit).Msg("set tunnel speedlimit")
				}
			}

			tlsConfig := &chrometls.Config{
				NextProtos:         []string{"h2", "http/1.1"},
				InsecureSkipVerify: u.Query().Get("insecure") == "true",
				ServerName:         u.Hostname(),
			}

			tlsConn, err := h.tlsDialer.Client(conn, tlsConfig)
			if err != nil {
				_ = conn.Close()
				return nil, err
			}

			err = tlsConn.HandshakeContext(ctx)
			if err != nil {
				_ = tlsConn.Close()
				return nil, err
			}

			return tlsConn, nil
		},
	}

	targetHost, targetPort, err := net.SplitHostPort(h.Config.RemoteListen[0])
	if err != nil {
		return nil, fmt.Errorf("invalid remote_listen addr: %s", h.Config.RemoteListen[0])
	}

	setupCtx, setupCancel := context.WithTimeout(ctx, time.Duration(cmp.Or(h.Config.DialTimeout, 10))*time.Second)
	defer setupCancel()
	streamCtx, streamCancel := context.WithCancel(ctx)

	pr, pw := ringbuffer.New(8192).Pipe()

	// see https://www.ietf.org/archive/id/draft-kazuho-httpbis-reverse-tunnel-00.html
	req, err := http.NewRequestWithContext(streamCtx, http.MethodConnect, "https://"+u.Host+HTTPTunnelReverseTCPPathPrefix+targetHost+"/"+targetPort+"/", pr)
	if err != nil {
		streamCancel()
		_ = pw.CloseWithError(err)
		return nil, err
	}
	req.ContentLength = -1
	req.Header.Set(":protocol", "websocket")
	req.Header.Set("content-type", "application/octet-stream")
	req.Header.Set("user-agent", TunnelUserAgent)
	if u.User != nil {
		req.Header.Set("authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(u.User.Username()+":"+first(u.User.Password()))))
	}
	if header, _ := ctx.Value(DialerHTTPHeaderContextKey).(http.Header); header != nil {
		log.Debug().Object("dialer_http_header", HTTPHeaderMarshalLogObject(header)).Msg("http2 dialer set extras headers")
		for key, values := range header {
			for _, value := range values {
				req.Header.Add(key, value)
			}
		}
	}

	var remoteAddr, localAddr net.Addr
	var netConn net.Conn
	closeTransport := func() error {
		var err error
		if netConn != nil {
			err = netConn.Close()
		}
		transport.CloseIdleConnections()
		return err
	}

	req = req.WithContext(httptrace.WithClientTrace(streamCtx, &httptrace.ClientTrace{
		GotConn: func(connInfo httptrace.GotConnInfo) {
			remoteAddr, localAddr = connInfo.Conn.RemoteAddr(), connInfo.Conn.LocalAddr()
			netConn = connInfo.Conn
		},
	}))

	stopSetupCancel := context.AfterFunc(setupCtx, streamCancel)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		stopSetupCancel()
		streamCancel()
		_ = pw.CloseWithError(err)
		_ = closeTransport()
		if err := setupCtx.Err(); err != nil {
			return nil, err
		}
		return nil, h.netSetupError("HTTP/2 round trip", u.Host, err)
	}
	if !stopSetupCancel() {
		_ = resp.Body.Close()
		streamCancel()
		err := setupCtx.Err()
		if err == nil {
			err = context.Canceled
		}
		_ = pw.CloseWithError(err)
		_ = closeTransport()
		return nil, err
	}

	if h.netPort != 0 {
		if err := h.checkNetResponse(resp, u.User.Username()); err != nil {
			streamCancel()
			_ = pw.CloseWithError(err)
			_ = closeTransport()
			_ = resp.Body.Close()
			return nil, err
		}
	} else {
		log.Debug().Int("resp_statuscode", resp.StatusCode).Object("resp_header", HTTPHeaderMarshalLogObject(resp.Header)).Msg("http2 dialer websocket response")

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusSwitchingProtocols {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			streamCancel()
			err := fmt.Errorf("proxy: read from %s error: status %d", u.Host, resp.StatusCode)
			_ = pw.CloseWithError(err)
			_ = closeTransport()
			return nil, err
		}
	}

	if remoteAddr == nil || localAddr == nil {
		remoteAddr, localAddr = &net.TCPAddr{}, &net.TCPAddr{}
	}

	conn := &http2Stream{
		body: resp.Body,
		pipe: pw,
		conn: netConn,
		closeRead: func(error) error {
			return errors.Join(resp.Body.Close(), closeTransport())
		},
		closeWrite: func(err error) error {
			if err != nil {
				return pw.CloseWithError(err)
			}
			return pw.Close()
		},
		cancel: streamCancel,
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

	return &TunnelListener{
		Listener: session,
		closer:   conn,
		ctx:      streamCtx,
	}, nil
}
