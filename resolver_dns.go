package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/phuslu/fastdns"
	"github.com/phuslu/log"
	"github.com/phuslu/lru"
	"github.com/puzpuzpuz/xsync/v4"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
)

type DnsResolverPool struct {
	localNames  bool
	Logger      *log.Logger
	Cache       *lru.TTLCache[DnsResolverCacheKey, []netip.Addr]
	TLSCache    *TLSClientSessionCache
	DisableIPv6 bool

	resolvers *xsync.Map[string, dnsresolvererr]
}

type DnsResolverCacheKey struct {
	Addr string
	Host string
}

type dnsresolvererr struct {
	DnsResolver *DnsResolver
	Err         error
}

func (pool *DnsResolverPool) Get(addr string, ttl time.Duration) (*DnsResolver, error) {
	if pool.resolvers == nil {
		pool.resolvers = xsync.NewMap[string, dnsresolvererr]()
	}
	racer, _ := pool.resolvers.LoadOrCompute(addr, func() (r dnsresolvererr, cancel bool) {
		r.DnsResolver = &DnsResolver{
			localNames: pool.localNames,
			Logger:     pool.Logger,
			Cache:      pool.Cache,
			Client: &fastdns.Client{
				Addr:    addr,
				Timeout: 5 * time.Second,
			},
			CacheDuration: cmp.Or(ttl, 600*time.Second),
			DisableIPv6:   pool.DisableIPv6,
		}

		tcp, udp := "tcp", "udp"
		if pool.DisableIPv6 {
			tcp, udp = "tcp4", "udp4"
		}

		u, err := url.Parse(addr)
		if err != nil {
			r.Err = fmt.Errorf("invalid dns_server addr: %s: %w", addr, err)
			return
		}

		switch u.Scheme {
		case "":
			hostport := addr
			if _, _, err := net.SplitHostPort(hostport); err != nil {
				hostport = net.JoinHostPort(hostport, "53")
			}
			r.DnsResolver.Client.Addr = hostport
		case "udp":
			hostport := u.Host
			if _, _, err := net.SplitHostPort(hostport); err != nil {
				hostport = net.JoinHostPort(hostport, "53")
			}
			r.DnsResolver.Client.Dialer = &fastdns.UDPDialer{
				Addr:     func() (u *net.UDPAddr) { u, _ = net.ResolveUDPAddr(udp, hostport); return }(),
				MaxConns: cmp.Or(uint16(first(strconv.Atoi(u.Query().Get("max_conns")))), 8),
			}
		case "tcp", "tls", "dot":
			port, timeout := "53", 4*time.Second
			var config *tls.Config
			if u.Scheme != "tcp" {
				port, timeout = "853", 5*time.Second
				config = &tls.Config{ServerName: u.Hostname(), ClientSessionCache: pool.TLSCache}
			}
			n, err := net.LookupPort(tcp, cmp.Or(u.Port(), port))
			if err != nil || u.Hostname() == "" || n == 0 {
				r.Err = fmt.Errorf("invalid dns_server addr: %s", addr)
				return
			}
			r.DnsResolver.Client.Dialer = &dnsTCPDialer{
				logger: pool.Logger,
				host:   u.Hostname(), port: n, network: tcp, tls: config, timeout: timeout,
				maxConns: cmp.Or(uint16(first(strconv.Atoi(u.Query().Get("max_conns")))), 8),
			}
		case "https", "http2", "h2", "doh":
			u.Scheme = "https"
			r.DnsResolver.Client.Dialer = &fastdns.HTTPDialer{
				Endpoint: u,
				Header: http.Header{
					"content-type": {"application/dns-message"},
					"user-agent":   {cmp.Or(u.Query().Get("user_agent"), DefaultUserAgent)},
				},
				Transport: &http2.Transport{
					TLSClientConfig: &tls.Config{
						ServerName:         u.Hostname(),
						ClientSessionCache: pool.TLSCache,
					},
					DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
						return (&tls.Dialer{Config: cfg}).DialContext(ctx, tcp, addr)
					},
					// A connection whose peer went silent is pinged and closed,
					// instead of timing out every query until tcp gives up.
					ReadIdleTimeout: 15 * time.Second,
					PingTimeout:     5 * time.Second,
				},
			}
		case "http3", "h3", "doh3":
			u.Scheme = "https"
			r.DnsResolver.Client.Dialer = &fastdns.HTTPDialer{
				Endpoint: u,
				Header: http.Header{
					"content-type": {"application/dns-message"},
					"user-agent":   {cmp.Or(u.Query().Get("user_agent"), DefaultUserAgent)},
				},
				Transport: &http3.Transport{
					DisableCompression: false,
					EnableDatagrams:    true,
					TLSClientConfig: &tls.Config{
						NextProtos:         []string{"h3"},
						InsecureSkipVerify: u.Query().Get("insecure") == "true",
						ServerName:         u.Hostname(),
						ClientSessionCache: pool.TLSCache,
					},
					QUICConfig: &quic.Config{
						DisablePathMTUDiscovery: false,
						EnableDatagrams:         true,
						MaxIncomingUniStreams:   200,
						MaxIncomingStreams:      200,
						BBROptions:              quic.BBROptions{FlexibleAppLimited: true},
					},
				},
			}
		default:
			r.Err = fmt.Errorf("invalid dns_server addr: %s", addr)
		}
		return
	})

	return racer.DnsResolver, racer.Err
}

// Resolve lazily so an offline start never caches a nil TCP address. A
// borrowed connection must return to its original pool even across a re-pin.
type dnsTCPDialer struct {
	logger        *log.Logger
	host, network string
	port          int
	tls           *tls.Config
	timeout       time.Duration
	maxConns      uint16
	pool          atomic.Pointer[fastdns.TCPDialer]
	// fails counts exchanges failed in a row. A captive portal may have
	// answered the bootstrap lookup, so repeated failures look the host up
	// again. Under a tun, the tun does it together with the bypass route.
	fails atomic.Int32
	tun   atomic.Bool
}

type dnsTCPConn struct {
	net.Conn
	pool   *fastdns.TCPDialer
	dialer *dnsTCPDialer
}

// fastdns closes a connection after a failed exchange and puts it back
// after a good one.
func (c *dnsTCPConn) Close() error {
	err := c.Conn.Close()
	c.pool.Put(c.Conn)
	c.dialer.fails.Add(1)
	return err
}

func (d *dnsTCPDialer) Put(conn net.Conn) {
	c := conn.(*dnsTCPConn)
	c.pool.Put(c.Conn)
	d.fails.Store(0)
}

func (d *dnsTCPDialer) newPool(ip netip.Addr) *fastdns.TCPDialer {
	return &fastdns.TCPDialer{
		Addr:      net.TCPAddrFromAddrPort(netip.AddrPortFrom(ip, uint16(d.port))),
		TLSConfig: d.tls, Timeout: d.timeout, MaxConns: d.maxConns,
	}
}

func (d *dnsTCPDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	pool := d.pool.Load()
	if pool != nil && pool.Addr != nil && d.fails.Load() >= 3 && !d.tun.Load() {
		if _, err := netip.ParseAddr(d.host); err != nil && d.pool.CompareAndSwap(pool, nil) {
			d.fails.Store(0)
			if d.logger != nil {
				d.logger.Warn().Str("dns_server", d.host).Str("dns_server_addr", pool.Addr.String()).Msg("dns server failing, resolving it again")
			}
			pool = nil
		}
	}
	if pool == nil {
		network := "ip"
		if d.network == "tcp4" {
			network = "ip4"
		}
		ctxLookup, cancel := context.WithTimeout(ctx, d.timeout)
		defer cancel()
		if err := ctxLookup.Err(); err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctxLookup, network, d.host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, &net.DNSError{Name: d.host, Err: "no such host"}
		}
		d.pool.CompareAndSwap(nil, d.newPool(ips[0].Unmap()))
		pool = d.pool.Load()
	}
	// The TUN owns bootstrap while its DNS host has no bypass route.
	if pool.Addr == nil {
		return nil, &net.DNSError{Name: d.host, Err: "waiting for tun bypass", IsTemporary: true}
	}
	conn, err := pool.DialContext(ctx, "", "")
	if err != nil {
		return nil, err
	}
	return &dnsTCPConn{conn, pool, d}, nil
}

// dnsResolvConfDialer follows the first IPv4 nameserver in /etc/resolv.conf,
// which the system rewrites on a network change, so an omitted
// global.dns_server never sticks to the previous network's server.
type dnsResolvConfDialer struct {
	logger  *log.Logger
	addr    atomic.Pointer[string]
	mtime   atomic.Int64
	checked atomic.Int64
}

// resolvConfNameserver returns the first IPv4 nameserver. A bare or zoned
// IPv6 such as fe80::1%en0 does not parse as a dns_server address.
func resolvConfNameserver(data []byte) string {
	if m := regexp.MustCompile(`(?m)^\s*nameserver\s+([\d\.]+)\s*$`).FindSubmatch(data); m != nil {
		return string(m[1])
	}
	return ""
}

func (d *dnsResolvConfDialer) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	// At most one stat a second; a changed file is read again.
	if now := time.Now().Unix(); d.checked.Swap(now) != now {
		if fi, err := os.Stat("/etc/resolv.conf"); err == nil && d.mtime.Swap(fi.ModTime().UnixNano()) != fi.ModTime().UnixNano() {
			if data, err := os.ReadFile("/etc/resolv.conf"); err == nil {
				if ns := resolvConfNameserver(data); ns != "" {
					ns = net.JoinHostPort(ns, "53")
					if old := d.addr.Swap(&ns); old != nil && *old != ns && d.logger != nil {
						d.logger.Info().Str("dns_server", ns).Str("previous_dns_server", *old).Msg("dns server follows resolv.conf")
					}
				}
			}
		}
	}
	if p := d.addr.Load(); p != nil {
		addr = *p
	}
	var dialer net.Dialer
	return dialer.DialContext(ctx, "udp", addr)
}

func (d *dnsResolvConfDialer) Put(conn net.Conn) {
	conn.Close()
}

type DnsResolver struct {
	localNames    bool
	Logger        *log.Logger
	Cache         *lru.TTLCache[DnsResolverCacheKey, []netip.Addr]
	CacheDuration time.Duration
	Client        *fastdns.Client
	DisableIPv6   bool
}

var godebugnetdns = strings.Contains(os.Getenv("GODEBUG"), "netdns=")

func isLinerHost(host string) bool {
	host = strings.TrimSuffix(host, ".")
	const suffix = ".liner"
	return len(host) >= len(suffix) && strings.EqualFold(host[len(host)-len(suffix):], suffix)
}

func isLinerAddress(address string) bool {
	host, _, err := net.SplitHostPort(address)
	return err == nil && isLinerHost(host)
}

func (r *DnsResolver) localName(host string) bool {
	return r != nil && r.localNames && isLinerHost(host)
}

func (r *DnsResolver) localAddress(address string) bool {
	return r != nil && r.localNames && isLinerAddress(address)
}

func (r *DnsResolver) lookupHTTPS(ctx context.Context, host string) ([]fastdns.NetHTTPS, error) {
	if r.localName(host) {
		return nil, net.InvalidAddrError("local name has no DNS records: " + host)
	}
	return r.Client.LookupHTTPS(ctx, host)
}

func (r *DnsResolver) LookupNetIP(ctx context.Context, network, host string) (ips []netip.Addr, err error) {
	if r.localName(host) {
		return nil, net.InvalidAddrError("local name has no DNS records: " + host)
	}
	if r.Cache != nil {
		if v, ok := r.Cache.Get(DnsResolverCacheKey{r.Client.Addr, host}); ok {
			return v, nil
		}
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}

	if r.DisableIPv6 {
		network = "ip4"
	}

	if !godebugnetdns {
		ips, err = r.Client.AppendLookupNetIP(ips, ctx, network, host)
	} else {
		ips, err = net.DefaultResolver.LookupNetIP(ctx, network, host)
	}
	if err != nil {
		if r.Logger != nil {
			r.Logger.Error().Err(err).Str("dns_server", r.Client.Addr).Str("host", host).NetIPAddrs("ips", ips).Msg("LookupNetIP")
		}
		if len(ips) == 0 {
			return nil, err
		}
	}

	if !r.DisableIPv6 {
		slices.SortStableFunc(ips, func(a, b netip.Addr) int { return cmp.Compare(btoi(b.Is4()), btoi(a.Is4())) })
	}

	if r.Cache != nil && r.CacheDuration > 0 && len(ips) > 0 {
		r.Cache.Set(DnsResolverCacheKey{r.Client.Addr, host}, ips, r.CacheDuration)
	}

	if r.Logger != nil {
		r.Logger.Debug().Str("dns_server", r.Client.Addr).Str("host", host).NetIPAddrs("ips", ips).Msg("LookupNetIP")
	}

	return ips, nil
}
