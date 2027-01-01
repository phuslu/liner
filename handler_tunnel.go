package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/phuslu/chrometls"
	"github.com/phuslu/log"
	"github.com/puzpuzpuz/xsync/v4"
)

var TunnelUserAgent = "Liner/" + version + " (" + runtime.GOOS + "; " + runtime.GOARCH + ") yamux/v5 quic-go/v0"

type TunnelHandler struct {
	Config          TunnelConfig
	MemoryListeners *xsync.Map[string, *MemoryListener]
	DnsResolver     *DnsResolver
	LocalDialer     Dialer
	Dialers         map[string]string

	tlsDialer    chrometls.Dialer
	netPort      uint16 // zero for legacy tunnels
	meshPin      *tunMeshPin
	relaySession string
	waitRetry    func(context.Context, time.Duration)
}

func (h *TunnelHandler) Load() error {
	if len(h.Config.RemoteListen) != 1 {
		return fmt.Errorf("invalid tunnel remote listen: %v", h.Config.RemoteListen)
	}

	h.netPort = 0
	h.relaySession = ""
	dialerURL := h.Dialers[h.Config.Dialer]
	scheme, _, _ := strings.Cut(dialerURL, "://")
	switch scheme {
	case "http", "ws", "https", "wss", "http2", "http3", "quic":
	default:
		return nil
	}

	addr := h.Config.RemoteListen[0]
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		host, _, _ = strings.Cut(addr, ":")
	}
	name, ok := strings.CutSuffix(host, ".liner")
	if !ok {
		return nil
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 || port[0] == '0' || addr[0] == '[' || name != "" && name != "exit" && name != "relay" && !validNetDeviceName(name) {
		return fmt.Errorf("invalid remote_listen addr: %s", addr)
	}
	u, err := url.Parse(dialerURL)
	if err != nil {
		return fmt.Errorf("invalid dialer %s URL: %T", h.Config.Dialer, err)
	}
	if scheme == "http" || scheme == "ws" || slices.Contains(u.Query()["insecure"], "true") {
		return fmt.Errorf("tunnel: remote %s requires verified TLS", addr)
	}
	if h.meshPin != nil && scheme != "https" && scheme != "http3" {
		return fmt.Errorf("tunnel: mesh pin requires https or http3: %w", errors.ErrUnsupported)
	}
	h.netPort = uint16(n)
	h.waitRetry = func(ctx context.Context, delay time.Duration) {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
		}
	}
	return nil
}

type tunnelStatusError struct {
	status     int
	retryAfter string
}

func (e *tunnelStatusError) Error() string {
	return fmt.Sprintf("tunnel: status %d", e.status)
}

// HTTP/2 GOAWAY debug data and QUIC close reasons can contain arbitrary peer text.
func (h *TunnelHandler) netSetupError(op, host string, err error) error {
	if h.netPort == 0 {
		return err
	}
	if errno, ok := errors.AsType[syscall.Errno](err); ok {
		return fmt.Errorf("tunnel: %s %s: %w", op, host, errno)
	}
	if e, ok := errors.AsType[net.Error](err); ok && e.Timeout() {
		return fmt.Errorf("tunnel: %s %s: timeout", op, host)
	}
	if errors.Is(err, io.EOF) {
		return fmt.Errorf("tunnel: %s %s: %w", op, host, io.EOF)
	}
	return fmt.Errorf("tunnel: %s %s: %T", op, host, err)
}

func (h *TunnelHandler) checkNetResponse(resp *http.Response, username string) error {
	if resp.StatusCode != http.StatusSwitchingProtocols && resp.StatusCode != http.StatusOK {
		e := &tunnelStatusError{status: resp.StatusCode}
		if e.status == http.StatusTooManyRequests {
			e.retryAfter = resp.Header.Get("Retry-After")
		}
		return e
	}

	listen := resp.Header.Get("X-Tunnel-Listen")
	name := resp.Header.Get("X-Tunnel-Name")
	addr, err := netip.ParseAddrPort(listen)
	if err != nil || addr.String() != listen || !IsMemoryAddress(addr.Addr()) || addr.Port() != h.netPort ||
		len(resp.Header.Values("X-Tunnel-Listen")) != 1 || len(resp.Header.Values("X-Tunnel-Name")) != 1 {
		return &tunnelStatusError{status: http.StatusBadRequest}
	}
	device, ok := strings.CutSuffix(username, ".liner")
	remote := h.Config.RemoteListen[0]
	want := device + ".liner:" + strconv.Itoa(int(h.netPort))
	if strings.HasPrefix(remote, "relay.liner:") {
		if h.relaySession == "" || len(resp.Header.Values("X-Liner-Relay-Session")) != 1 ||
			resp.Header.Get("X-Liner-Relay-Session") != h.relaySession {
			return &tunnelStatusError{status: http.StatusBadRequest}
		}
		want = remote
	} else if strings.HasPrefix(remote, "exit.liner:") {
		want = remote
	}
	if !ok || !validNetDeviceName(device) || name != want ||
		!strings.HasPrefix(remote, ".liner:") && name != remote {
		return &tunnelStatusError{status: http.StatusBadRequest}
	}
	log.Info().Str("remote_listen", remote).Str("dialer", h.Config.Dialer).Msgf("tunnel assigned %s (%s)", addr, name)
	return nil
}

func tunnelRetryDelay(attempt, status int, retryAfter string) time.Duration {
	switch status {
	case 400, 401, 403, 404, 409:
		return time.Minute
	case 429:
		n, err := strconv.ParseUint(retryAfter, 10, 64)
		if err != nil {
			return time.Minute
		}
		return time.Duration(min(300, max(10, n))) * time.Second
	}
	// Equal jitter, in whole seconds, with a one-second floor.
	limit := min(60, 1<<min(attempt-1, 6))
	return time.Duration(limit-int(log.Fastrandn(uint32(limit/2+1)))) * time.Second
}

func (h *TunnelHandler) Serve(ctx context.Context) {
	var attempt int
	var canceled <-chan struct{}
	loop := func(ctx context.Context) error {
		dialerURL := h.Dialers[h.Config.Dialer]
		dialerScheme, _, _ := strings.Cut(dialerURL, "://")

		relay := h.netPort != 0 && strings.HasPrefix(h.Config.RemoteListen[0], "relay.liner:")
		if relay {
			var id [16]byte
			rand.Read(id[:])
			h.relaySession = hex.EncodeToString(id[:])
			header, _ := ctx.Value(DialerHTTPHeaderContextKey).(http.Header)
			header = header.Clone()
			if header == nil {
				header = make(http.Header)
			}
			header.Set("X-Liner-Relay-Session", h.relaySession)
			ctx = context.WithValue(ctx, DialerHTTPHeaderContextKey, header)
		}

		var ln net.Listener
		var err error
		switch dialerScheme {
		case "http", "https", "ws", "wss":
			ln, err = h.h1tunnel(ctx, h.Config.Dialer, dialerURL)
		case "http2":
			ln, err = h.h2tunnel(ctx, h.Config.Dialer, dialerURL)
		case "http3", "quic":
			ln, err = h.h3tunnel(ctx, h.Config.Dialer, dialerURL)
		case "ssh", "ssh2":
			ln, err = h.sshtunnel(ctx, h.Config.Dialer, dialerURL)
		default:
			log.Fatal().Str("tunnel_dialer_name", h.Config.Dialer).Str("tunnel_dialer_scheme", dialerScheme).Msg("dialer tunnel is unsupported")
		}
		if err != nil {
			return err
		}

		defer ln.Close()

		if h.netPort != 0 {
			attempt = 0
		} else {
			log.Info().Msgf("Listening on remote %s", h.Config.RemoteListen[0])
		}

		exit := make(chan error, 1)
		go func() {
			// Accept connections from the remote side
			for {
				rconn, err := ln.Accept()
				if err != nil || rconn == nil || reflect.ValueOf(rconn).IsNil() {
					exit <- err
					if h.netPort != 0 {
						return
					}
					log.Error().Err(err).Any("rconn", rconn).Msg("Failed to accept remote connection")
					time.Sleep(10 * time.Millisecond)
					ln.Close()
					return
				}
				if relay {
					// A relay must never reach proxy_pass or the shared memory listeners.
					rconn.Close()
					continue
				}
				go h.handle(ctx, rconn, h.Config.ProxyPass)
			}
		}()

		var done <-chan struct{}
		if doner, ok := ln.(interface {
			Done() <-chan struct{}
		}); ok {
			done = doner.Done()
		}

		select {
		case <-canceled:
		case <-exit:
			log.Info().Msg("tunnel listener accepting is exit")
		case <-done:
			log.Info().Msg("tunnel listener connection is done")
		}

		return nil
	}

	if h.netPort != 0 {
		canceled = ctx.Done()
		for ctx.Err() == nil {
			err := loop(ctx)
			if ctx.Err() != nil {
				return
			}
			attempt++
			var status int
			var retryAfter string
			reason := "session ended"
			warn := log.Warn()
			if e, ok := errors.AsType[*tunnelStatusError](err); ok {
				status, retryAfter = e.status, e.retryAfter
				reason = "registration rejected"
				if status == http.StatusBadRequest {
					log.Error().Str("remote_listen", h.Config.RemoteListen[0]).Str("dialer", h.Config.Dialer).Int("status", status).Msg("invalid tunnel registration or assignment")
				}
			} else if err != nil {
				reason = "network error"
				warn.Err(err)
			}
			delay := tunnelRetryDelay(attempt, status, retryAfter)
			warn.
				Str("remote_listen", h.Config.RemoteListen[0]).
				Str("dialer", h.Config.Dialer).
				Int("attempt", attempt).
				Int("status", status).
				Str("reason", reason).
				Int("retry_after", int(delay/time.Second)).
				Msg("tunnel retry")
			h.waitRetry(ctx, delay)
		}
		return
	}

	last := time.Now()
	for {
		if err := loop(ctx); err != nil {
			log.Error().Err(err).Msgf("Failed to listen remote %s", h.Config.RemoteListen[0])
			time.Sleep(2 * time.Second)
		}
		delay := time.Duration(5+log.Fastrandn(10)) * time.Second
		if time.Since(last) > 1*time.Minute {
			delay = 2 * time.Second
		}
		log.Info().Dur("delay_ms", delay).Msg("tunnel loop...")
		time.Sleep(delay)
		last = time.Now()
	}
}

func (h *TunnelHandler) handle(ctx context.Context, rconn net.Conn, laddr string) {
	if h.MemoryListeners != nil {
		if ml, ok := h.MemoryListeners.Load(h.Config.ProxyPass); ok && ml != nil {
			log.Info().NetAddr("remote_host", rconn.RemoteAddr()).NetAddr("local_addr", ml.Addr()).Msg("tunnel handler memory listener local addr")
			if err := ml.SendConn(rconn); err != nil {
				log.Warn().Err(err).NetAddr("remote_host", rconn.RemoteAddr()).Msg("tunnel handler memory listener send conn error")
				_ = rconn.Close()
			}
			return
		}
	}

	defer rconn.Close()

	raddr := AddrPortFromNetAddr(rconn.RemoteAddr())
	ctx = context.WithValue(ctx, DialerHTTPHeaderContextKey, http.Header{
		"X-Forwarded-For": []string{raddr.Addr().String()},
	})

	if h.Config.DialTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Duration(h.Config.DialTimeout)*time.Second)
		defer cancel()
	}

	log.Info().NetIPAddrPort("remote_addr", raddr).Str("local_addr", laddr).Msg("tunnel handler connect local addr")
	lconn, err := h.LocalDialer.DialContext(ctx, "tcp", laddr)
	if err != nil {
		log.Error().Err(err).Msgf("Fail to dial %v", laddr)
		return
	}
	defer lconn.Close()

	go func() {
		defer rconn.Close()
		defer lconn.Close()
		_, err := io.Copy(rconn, lconn)
		if err != nil && !errors.Is(err, net.ErrClosed) {
			log.Error().Err(err).NetAddr("src_addr", lconn.RemoteAddr()).NetAddr("dest_addr", rconn.RemoteAddr()).Msg("tunnel forwarding error")
		}
	}()

	_, err = io.Copy(lconn, rconn)
	if err != nil {
		log.Error().Err(err).NetAddr("src_addr", rconn.RemoteAddr()).NetAddr("dest_addr", lconn.RemoteAddr()).Msg("tunnel forwarding error")
	}
}

type TunnelListener struct {
	net.Listener
	closer io.Closer
	ctx    context.Context
}

func (ln *TunnelListener) Accept() (net.Conn, error) {
	if session, ok := ln.Listener.(interface {
		RemoteAddr() net.Addr
	}); ok {
		log.Debug().Type("listen_type", ln.Listener).NetAddr("remote_addr", session.RemoteAddr()).Msg("tunnel listener accept conn")
	}
	return ln.Listener.Accept()
}

func (ln *TunnelListener) Close() (err error) {
	var errs []error
	for _, closer := range []io.Closer{ln.Listener, ln.closer} {
		if closer != nil {
			errs = append(errs, closer.Close())
		}
	}
	return errors.Join(errs...)
}

func (ln *TunnelListener) Done() <-chan struct{} {
	if ln.ctx == nil {
		return nil
	}
	return ln.ctx.Done()
}
