package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"runtime"
	"strings"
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

	tlsDialer chrometls.Dialer
}

func (h *TunnelHandler) Load() error {
	if len(h.Config.RemoteListen) != 1 {
		return fmt.Errorf("invalid tunnel remote listen: %v", h.Config.RemoteListen)
	}

	return nil
}

func (h *TunnelHandler) Serve(ctx context.Context) {
	loop := func(ctx context.Context) bool {
		dialerURL := h.Dialers[h.Config.Dialer]
		dialerScheme, _, _ := strings.Cut(dialerURL, "://")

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
			log.Error().Err(err).Msgf("Failed to listen remote %s", h.Config.RemoteListen[0])
			time.Sleep(2 * time.Second)
			return true
		}

		defer ln.Close()

		log.Info().Msgf("Listening on remote %s", h.Config.RemoteListen[0])

		exit := make(chan error, 1)
		go func() {
			// Accept connections from the remote side
			for {
				rconn, err := ln.Accept()
				if err != nil || rconn == nil || reflect.ValueOf(rconn).IsNil() {
					exit <- err
					log.Error().Err(err).Any("rconn", rconn).Msg("Failed to accept remote connection")
					time.Sleep(10 * time.Millisecond)
					ln.Close()
					return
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
		case <-exit:
			log.Info().Msg("tunnel listener accepting is exit")
		case <-done:
			log.Info().Msg("tunnel listener connection is done")
		}

		return true
	}

	last := time.Now()
	for loop(ctx) {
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
