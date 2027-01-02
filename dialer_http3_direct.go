package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

// Backoff (retry) delays negotiation or, while connected, only new streams.
// directMu guards the table and timers. Removed connections can only drain.
type http3Direct struct {
	target        string
	ctx           context.Context
	cancel        context.CancelFunc
	conn          *quic.Conn
	streams       int
	pending       int // subset of streams awaiting confirmation
	last, expires time.Time
	expiry, renew *time.Timer
	attempts      int
	renewFailures int
	retry         time.Time
}

func (c *http3ClientConn) releaseTransport() {
	if c.transportRefs.Add(-1) == 0 {
		closeHTTP3Transport(c.transport)
	}
}

func (d *HTTP3Dialer) checkDirectPin() {
	if d.meshPin != nil {
		if ip := d.meshPin.ip.Load(); ip != d.directPin {
			d.drainDirect()
			d.directPin = ip
		}
	}
}

func (d *HTTP3Dialer) drainDirect() {
	for _, s := range d.direct {
		s.stop(s.streams == 0)
	}
	clear(d.direct)
}

func (s *http3Direct) stop(closeConn bool) {
	if s.cancel != nil {
		s.cancel()
	}
	if s.conn == nil {
		return
	}
	s.renew.Stop()
	if closeConn {
		s.expiry.Stop()
		if s.conn.Context().Err() == nil {
			go s.conn.CloseWithError(0, "")
		}
	}
}

func (d *HTTP3Dialer) startDirect(c *http3ClientConn, target string) {
	d.directMu.Lock()
	defer d.directMu.Unlock()
	d.checkDirectPin()
	if d.conn.Load() != c || c.ip != d.directPin {
		return
	}
	now := time.Now()
	var attempts int
	if old := d.direct[target]; old != nil {
		if old.conn != nil || old.retry.IsZero() || now.Before(old.retry) {
			return
		}
		attempts = old.attempts
	} else if len(d.direct) >= 256 {
		for k, v := range d.direct {
			if v.conn == nil && !v.retry.IsZero() && !now.Before(v.retry) {
				delete(d.direct, k)
			}
		}
		if len(d.direct) >= 256 {
			return
		}
	}
	// The entry may have closed between CONNECT and the hint. Never
	// resurrect a socket whose last owner has already started closing it.
	for {
		n := c.transportRefs.Load()
		if n == 0 {
			return
		}
		if c.transportRefs.CompareAndSwap(n, n+1) {
			break
		}
	}
	if d.direct == nil {
		d.direct = make(map[string]*http3Direct)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &http3Direct{target: target, ctx: ctx, cancel: cancel, attempts: attempts, last: now}
	d.direct[target] = s
	go d.connectDirect(c, s)
}

const minDirectRetryBudget = 2 * time.Second

var (
	errDirectDenied  = errors.New("http3dialer: direct denied")
	errDirectTimeout = errors.New("http3dialer: direct confirmation timeout")
)

func (d *HTTP3Dialer) failDirect(s *http3Direct, err error) {
	d.directMu.Lock()
	d.checkDirectPin()
	// A deliberate close removes the generation under this same lock before
	// the connection's Done callback can record a failure against it.
	if d.direct[s.target] != s {
		d.directMu.Unlock()
		return
	}
	now := time.Now()
	if s.conn != nil && !now.Before(s.expires) {
		d.directMu.Unlock()
		d.expireDirect(s)
		return
	}
	if err == errDirectTimeout && now.Before(s.retry) {
		d.directMu.Unlock()
		return
	}
	n := s.attempts + 1
	delay := min(30*time.Second<<min(n-1, 5), 10*time.Minute)
	if errors.Is(err, errDirectDenied) {
		delay = 10 * time.Minute
	}
	// Keep renewing only for confirmed streams, not other pending opens.
	if err == errDirectTimeout && s.streams > s.pending {
		s.attempts, s.retry = n, now.Add(delay)
	} else {
		s.stop(err != errDirectTimeout || s.streams == 0)
		d.direct[s.target] = &http3Direct{target: s.target, attempts: n, retry: now.Add(delay)}
	}
	d.directMu.Unlock()
	if d.Logger != nil {
		d.Logger.Warn("http3 direct failed", "target", s.target, "reason", err, "attempt", n, "retry_after", delay)
	}
}

// Use the same ephemeral client certificate for renewals across entry restarts.
func (d *HTTP3Dialer) directConfig() (*tls.Config, error) {
	d.directMu.Lock()
	cfg := d.directTLS
	d.directMu.Unlock()
	if cfg != nil {
		return cfg, nil
	}
	cfg, err := GenerateTLSConfig()
	if err != nil {
		return nil, err
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = []string{"liner-direct"}
	cfg.SessionTicketsDisabled = true
	d.directMu.Lock()
	defer d.directMu.Unlock()
	if d.directTLS == nil {
		d.directTLS = cfg
	}
	return d.directTLS, nil
}

func (d *HTTP3Dialer) requestDirect(ctx context.Context, c *http3ClientConn, s *http3Direct, cfg *tls.Config, port uint16, grantLimited bool) (netDirectResult, error) {
	var out netDirectResult
	data, err := json.Marshal(struct {
		Target string `json:"target"`
		netDirectPeer
	}{s.target, netDirectPeer{directFingerprint(cfg.Certificates[0].Certificate[0]), directAddresses(port)}})
	if err != nil {
		return out, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+d.Host+"/console/api/direct", bytes.NewReader(data))
	if err != nil {
		return out, errors.New("http3dialer: invalid direct request")
	}
	req.SetBasicAuth(d.Username, d.Password)
	req.Header.Set("Content-Type", "application/json")
	deadline, _ := ctx.Deadline()
	shortGrant := grantLimited && time.Until(deadline) < minDirectRetryBudget
	resp, err := c.client.RoundTrip(req)
	if err != nil {
		// A deadline squeezed by grant expiry says nothing about the shared entry.
		grantTimeout := shortGrant && errors.Is(err, context.DeadlineExceeded)
		if resp == nil && s.ctx.Err() == nil && !grantTimeout {
			d.forgetHTTP3ClientConn(c)
		}
		return out, fmt.Errorf("http3dialer: direct POST failed: %T", err)
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusUnauthorized, http.StatusNotFound:
		return out, fmt.Errorf("%w: status %d", errDirectDenied, resp.StatusCode)
	default:
		return out, fmt.Errorf("http3dialer: direct status %d", resp.StatusCode)
	}
	data, err = io.ReadAll(io.LimitReader(resp.Body, netDirectMaxSize+1))
	if err != nil || len(data) > netDirectMaxSize || decodeConsole(bytes.NewReader(data), &out) != nil || out.ExpiresIn <= 0 || len(out.Addrs) == 0 {
		return out, errors.New("http3dialer: invalid direct response")
	}
	out.ExpiresIn = min(out.ExpiresIn, netDirectTTL)
	if !out.validCandidates() {
		return out, errors.New("http3dialer: invalid direct candidates")
	}
	return out, nil
}

func (d *HTTP3Dialer) connectDirect(c *http3ClientConn, s *http3Direct) {
	defer c.releaseTransport()
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	cfg, err := d.directConfig()
	if err != nil {
		d.failDirect(s, err)
		return
	}
	start := time.Now()
	out, err := d.requestDirect(ctx, c, s, cfg, AddrPortFromNetAddr(c.conn.LocalAddr()).Port(), false)
	if err != nil {
		d.failDirect(s, err)
		return
	}
	expires := start.Add(time.Duration(out.ExpiresIn) * time.Second)
	conn, err := raceDirect(ctx, c, cfg, out)
	if err != nil {
		d.failDirect(s, err)
		return
	}
	d.directMu.Lock()
	d.checkDirectPin()
	if d.direct[s.target] != s || ctx.Err() != nil || !time.Now().Before(expires) {
		d.directMu.Unlock()
		conn.CloseWithError(0, "")
		d.failDirect(s, context.DeadlineExceeded)
		return
	}
	s.conn = conn
	s.attempts = 0
	s.expires = expires
	s.expiry = time.AfterFunc(time.Until(expires), func() { d.expireDirect(s) })
	s.renew = time.AfterFunc(min(30*time.Second, time.Until(expires)/2), func() { d.renewDirect(s, cfg, out.Fingerprint, 10*time.Second) })
	c.transportRefs.Add(1)
	context.AfterFunc(conn.Context(), func() {
		defer c.releaseTransport()
		if s.ctx.Err() == nil {
			d.failDirect(s, fmt.Errorf("http3dialer: direct disconnected: %T", context.Cause(conn.Context())))
		} else {
			s.expiry.Stop() // A draining peer may disconnect before its last stream is released.
		}
	})
	d.directMu.Unlock()
	if d.Logger != nil {
		d.Logger.Info("http3 direct connected", "target", s.target, "remote_addr", conn.RemoteAddr(), "elapsed", time.Since(start))
	}
}

func raceDirect(ctx context.Context, c *http3ClientConn, cfg *tls.Config, out netDirectResult) (*quic.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cfg = cfg.Clone()
	cfg.InsecureSkipVerify = true // Only the leaf fingerprint in the grant is trusted.
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if cs.DidResume || cs.NegotiatedProtocol != "liner-direct" || len(cs.PeerCertificates) == 0 || subtle.ConstantTimeCompare([]byte(directFingerprint(cs.PeerCertificates[0].Raw)), []byte(out.Fingerprint)) != 1 {
			return errors.New("http3dialer: invalid direct handshake")
		}
		return nil
	}
	winners := make(chan *quic.Conn)
	failures := make(chan error, len(out.Addrs))
	for _, addr := range out.Addrs {
		c.transportRefs.Add(1)
		go func() {
			defer c.releaseTransport()
			ap, _ := netip.ParseAddrPort(addr)
			if !directRoute(ap) {
				failures <- errors.New("http3dialer: no safe direct route")
				return
			}
			conn, err := c.transport.Dial(ctx, net.UDPAddrFromAddrPort(ap), cfg, &quic.Config{
				KeepAlivePeriod:            5 * time.Second,
				MaxIdleTimeout:             15 * time.Second,
				MaxIncomingStreams:         -1,
				MaxIncomingUniStreams:      -1,
				MaxStreamReceiveWindow:     12 * 1024 * 1024,
				MaxConnectionReceiveWindow: 100 * 1024 * 1024,
				BBROptions:                 quic.BBROptions{FlexibleAppLimited: true},
			})
			if err != nil {
				failures <- fmt.Errorf("http3dialer: direct handshake failed: %T", err)
				return
			}
			select {
			case winners <- conn:
			case <-ctx.Done():
				conn.CloseWithError(0, "")
			}
		}()
	}
	var last error
	for range out.Addrs {
		select {
		case conn := <-winners:
			return conn, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case last = <-failures:
		}
	}
	return nil, last
}

func (d *HTTP3Dialer) expireDirect(s *http3Direct) {
	d.directMu.Lock()
	if time.Now().Before(s.expires) {
		d.directMu.Unlock()
		return
	}
	var streams int
	if d.direct[s.target] == s {
		streams = s.streams
		delete(d.direct, s.target)
	}
	s.stop(true)
	d.directMu.Unlock()
	if streams > 0 && d.Logger != nil {
		d.Logger.Warn("http3 direct grant expired", "target", s.target, "streams", streams, "reason", "renewal did not succeed before expiry")
	}
}

func (d *HTTP3Dialer) renewDirect(s *http3Direct, cfg *tls.Config, fp string, timeout time.Duration) {
	d.directMu.Lock()
	d.checkDirectPin()
	if d.direct[s.target] != s {
		d.directMu.Unlock()
		return
	}
	if s.streams == 0 && time.Since(s.last) >= 5*time.Minute {
		delete(d.direct, s.target)
		s.stop(true)
		d.directMu.Unlock()
		return
	}
	until := s.expires
	d.directMu.Unlock()
	if !directRoute(AddrPortFromNetAddr(s.conn.RemoteAddr())) {
		d.failDirect(s, errors.New("http3dialer: direct route changed"))
		return
	}
	deadline := time.Now().Add(timeout)
	grantLimited := until.Before(deadline)
	if grantLimited {
		deadline = until
	}
	ctx, cancel := context.WithDeadline(s.ctx, deadline)
	defer cancel()
	var out netDirectResult
	var start time.Time
	c, err := d.dialClientConn(ctx)
	if err == nil && ctx.Err() == nil {
		start = time.Now()
		out, err = d.requestDirect(ctx, c, s, cfg, AddrPortFromNetAddr(s.conn.LocalAddr()).Port(), grantLimited)
		if errors.Is(err, errDirectDenied) {
			d.failDirect(s, err)
			return
		}
		if err == nil && fp != out.Fingerprint {
			d.failDirect(s, errors.New("http3dialer: direct fingerprint changed"))
			return
		}
	} else {
		err = errors.New("http3dialer: entry unavailable")
	}
	d.directMu.Lock()
	d.checkDirectPin()
	if d.direct[s.target] != s || !time.Now().Before(until) {
		d.directMu.Unlock()
		return
	}
	expires := start.Add(time.Duration(out.ExpiresIn) * time.Second)
	if err == nil && ctx.Err() == nil && time.Now().Before(expires) {
		s.expires = expires
		s.expiry.Reset(time.Until(expires))
		s.renew.Reset(min(30*time.Second, time.Until(expires)/2))
		s.renewFailures = 0
		d.directMu.Unlock()
		return
	}
	s.renewFailures++
	n := s.renewFailures
	const delay = 5 * time.Second
	retry := time.Until(until) >= delay+minDirectRetryBudget
	if retry {
		s.renew.Reset(delay)
	}
	d.directMu.Unlock()
	if err == nil {
		err = context.DeadlineExceeded
	}
	if d.Logger != nil && retry {
		d.Logger.Warn("http3 direct renewal failed", "target", s.target, "reason", err, "attempt", n, "retry_after", delay)
	} else if d.Logger != nil {
		d.Logger.Warn("http3 direct renewal failed", "target", s.target, "reason", err, "attempt", n)
	}
}

type http3DirectStream struct {
	*netQuicStreamConn
	release func()
}

func (c *http3DirectStream) Close() error {
	err := c.netQuicStreamConn.Close()
	c.release()
	return err
}

// A nil connection and nil error mean retry via CONNECT. Never replay a
// stream after returning it: the caller may already have written payload.
func (d *HTTP3Dialer) dialDirect(ctx context.Context, target string) (net.Conn, error) {
	d.directMu.Lock()
	d.checkDirectPin()
	s := d.direct[target]
	now := time.Now()
	if s == nil || s.conn == nil || now.Before(s.retry) || !now.Before(s.expires) || s.conn.Context().Err() != nil {
		d.directMu.Unlock()
		return nil, nil
	}
	s.streams++
	s.pending++
	d.directMu.Unlock()
	release := func(pending bool) {
		d.directMu.Lock()
		if pending {
			s.pending--
		}
		s.streams--
		s.last = time.Now()
		if s.streams == 0 && d.direct[target] != s {
			s.stop(true)
		}
		d.directMu.Unlock()
	}
	setup, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	stream, err := s.conn.OpenStreamSync(setup)
	if err == nil {
		c := &netQuicStreamConn{stream: stream, conn: s.conn}
		stop := context.AfterFunc(setup, c.abort)
		var ack [1]byte
		if _, err = io.WriteString(c, HTTP3TunnelOpenFrame); err == nil {
			if _, err = io.ReadFull(c, ack[:]); err == nil && ack[0] != 0 {
				err = errors.New("http3dialer: bad direct confirmation")
			}
		}
		if stop() && err == nil && setup.Err() == nil {
			d.directMu.Lock()
			d.checkDirectPin()
			now := time.Now()
			if d.direct[target] == s && now.Before(s.expires) && setup.Err() == nil {
				s.pending--
				// An already pending confirmation must not undo a concurrent timeout.
				if s.attempts != 0 && !now.Before(s.retry) {
					s.attempts, s.retry = 0, time.Time{}
				}
				d.directMu.Unlock()
				return &http3DirectStream{c, sync.OnceFunc(func() { release(false) })}, nil
			}
			d.directMu.Unlock()
		}
		c.abort()
	}
	if setup.Err() != nil && ctx.Err() == nil {
		d.failDirect(s, errDirectTimeout)
	}
	release(true)
	return nil, ctx.Err()
}
