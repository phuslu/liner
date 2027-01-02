package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/phuslu/chrometls"
)

var _ Dialer = (*HTTPDialer)(nil)

type HTTPDialer struct {
	Username    string
	Password    string
	Host        string
	Port        string
	TLS         bool
	PSK         string
	Websocket   bool
	Insecure    bool
	ECH         bool
	UserAgent   string
	CACert      string
	Resolve     string
	IdleTimeout time.Duration
	Headers     []string
	Dialer      Dialer
	TLSCache    chrometls.ClientSessionCache
	Logger      *slog.Logger
	DnsResolver *DnsResolver

	meshPin   *tunMeshPin
	mu        sync.Mutex
	tlsConfig *chrometls.Config
	tlsDialer chrometls.Dialer
}

func (d *HTTPDialer) init() error {
	if !d.TLS || d.tlsConfig != nil {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.TLSCache == nil {
		d.TLSCache = chrometls.NewLRUClientSessionCache(32)
	}

	d.tlsConfig = &chrometls.Config{
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: d.Insecure,
		ServerName:         d.Host,
		ClientSessionCache: d.TLSCache,
	}
	if d.CACert != "" {
		caData, err := os.ReadFile(d.CACert)
		if err != nil {
			return err
		}

		d.tlsConfig.RootCAs = x509.NewCertPool()
		d.tlsConfig.RootCAs.AppendCertsFromPEM(caData)
	}

	return nil
}

var CRLFCRLF = []byte{'\r', '\n', '\r', '\n'}

func (d *HTTPDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := d.init(); err != nil {
		return nil, err
	}

	switch network {
	case "tcp", "tcp6", "tcp4":
	default:
		return nil, errors.ErrUnsupported
	}

	port := cmp.Or(d.Port, map[bool]string{false: "80", true: "443"}[d.TLS])
	hostport := net.JoinHostPort(cmp.Or(d.Resolve, d.Host), port)

	dialer := d.Dialer
	md, err := lookupMemoryDialer(ctx, hostport)
	if err != nil {
		return nil, err
	}
	if d.meshPin != nil {
		host, err := d.meshPin.host()
		if err != nil {
			return nil, fmt.Errorf("httpdialer: %w", err)
		}
		if md == nil {
			hostport = net.JoinHostPort(host, port)
		}
	}
	if md != nil {
		if d.Logger != nil {
			d.Logger.Info("http dialer switch to memory dialer", "memory_dialer_address", hostport)
		}
		hostport = md.Address
		if IsMemoryAddress(addr) {
			// Target is a memory address, skip HTTP CONNECT
			return md.DialContext(ctx, network, hostport)
		}
		dialer = md
	}

	conn, err := dialer.DialContext(ctx, network, hostport)
	if err != nil {
		return nil, err
	}
	closeConn := &conn
	defer func() {
		if closeConn != nil {
			(*closeConn).Close()
		}
	}()

	if d.TLS {
		if d.tlsConfig == nil {
			return nil, errors.New("httpdialer: empty tls config")
		}
		tlsConfig := d.tlsConfig
		if d.ECH {
			https, err := d.DnsResolver.lookupHTTPS(ctx, d.Host)
			if err != nil {
				return nil, fmt.Errorf("lookup https %v error: %w", d.Host, err)
			}
			if len(https) == 0 || len(https[0].ECH) == 0 {
				return nil, fmt.Errorf("lookup https %v error: emtpy record", d.Host)
			}
			tlsConfig = tlsConfig.Clone()
			tlsConfig.TLS13Only = true
			tlsConfig.ECHConfigList = https[0].ECH
		}
		tlsConn, err := d.tlsDialer.Client(conn, tlsConfig)
		if err != nil {
			return nil, err
		}
		err = tlsConn.HandshakeContext(ctx)
		if err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	if d.PSK != "" {
		if d.Websocket {
			return nil, fmt.Errorf("httpdialer: invalid psk option in websocket for %s", net.JoinHostPort(d.Host, d.Port))
		}
		sha1sum := sha1.Sum(s2b(d.PSK))
		nonce := binary.LittleEndian.Uint64(sha1sum[:8])
		conn = &Chacha20NetConn{
			Conn:   conn,
			Writer: must(Chacha20NewStreamCipher([]byte(d.PSK), nonce)),
			Reader: must(Chacha20NewStreamCipher([]byte(d.PSK), nonce)),
		}
	}

	buf := AppendableBytes(make([]byte, 0, 2048))

	if !d.Websocket {
		buf = buf.Str("CONNECT ").Str(addr).Str(" HTTP/1.1\r\n")
		buf = buf.Str("host: ").Str(addr).Str("\r\n")
	} else {
		// see https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-connect-tcp-05
		host, port, _ := net.SplitHostPort(addr)
		key := base64.StdEncoding.EncodeToString(fmt.Appendf(nil, "%x%x\n", fastrandn(1<<32-1), fastrandn(1<<32-1)))
		buf = buf.Str("GET ").Str(HTTPWellknownBase64PathPrefix).Base64(s2b(HTTPTunnelConnectTCPPathPrefix + host + "/" + port + "/")).Str(" HTTP/1.1\r\n")
		buf = buf.Str("host: ").Str(d.Host).Str("\r\n")
		buf = buf.Str("connection: Upgrade\r\n")
		buf = buf.Str("upgrade: websocket\r\n")
		buf = buf.Str("sec-websocket-version: 13\r\n")
		buf = buf.Str("sec-websocket-key: ").Str(key).Str("\r\n")
	}
	if d.Username != "" {
		buf = buf.Str("proxy-authorization: Basic ").Base64(s2b(d.Username + ":" + d.Password)).Str("\r\n")
	}
	if header, _ := ctx.Value(DialerHTTPHeaderContextKey).(http.Header); header != nil {
		for key, values := range header {
			for _, value := range values {
				buf = buf.Str(key).Str(": ").Str(value).Str("\r\n")
			}
		}
	}
	buf = buf.Str("user-agent: ").Str(cmp.Or(d.UserAgent, DefaultUserAgent)).Str("\r\n")
	if d.IdleTimeout >= time.Second {
		buf = buf.Str("x-forwarded-idletimeout: ").Str(d.IdleTimeout.String()).Str("\r\n")
	}
	for _, s := range d.Headers {
		buf = buf.Str(s).Str("\r\n")
	}
	buf = buf.Str("\r\n")

	if _, err := conn.Write(buf); err != nil {
		return nil, errors.New("httpdialer: failed to write greeting to HTTP proxy at " + d.Host + ": " + err.Error())
	}

	// see https://github.com/golang/go/issues/5373
	buf = buf[:cap(buf)]
	for i := range buf {
		buf[i] = 0
	}

	b := buf
	total := 0

	if deadline, ok := ctx.Deadline(); ok {
		conn.SetDeadline(deadline)
		defer conn.SetDeadline(time.Time{})
	}

	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		total += n
		buf = buf[n:]

		if i := bytes.Index(b, CRLFCRLF); i > 0 {
			if i+4 < total {
				conn = &ConnWithData{conn, b[i+4 : total]}
			}
			break
		}
	}

	status := 0
	_, after, ok := bytes.Cut(b, []byte{' '})
	if !ok {
		return nil, fmt.Errorf("httpdialer: failed to connect %s via %s: invalid response", addr, d.Host)
	}
	for i, c := range after {
		if i == 3 || c < '0' || c > '9' {
			break
		}
		status = status*10 + int(c-'0')
	}
	if status != http.StatusOK && status != http.StatusSwitchingProtocols {
		return nil, fmt.Errorf("httpdialer: failed to connect %s via %s: status %d", addr, d.Host, status)
	}

	closeConn = nil
	return conn, nil
}
