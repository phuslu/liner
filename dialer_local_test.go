package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/phuslu/fastdns"
	"github.com/phuslu/lru"
	"github.com/puzpuzpuz/xsync/v4"
)

func TestPublicOnlyIP(t *testing.T) {
	if isPublicIP(netip.Addr{}) {
		t.Error("accepted invalid address")
	}
	for _, s := range []string{
		"0.0.0.0", "0.255.255.255", "10.1.2.3", "100.64.0.0", "100.127.255.255",
		"127.0.0.1", "169.254.169.254", "172.16.0.0", "172.31.255.255",
		"192.0.0.9", "192.0.2.1", "192.168.1.1", "198.18.0.0", "198.19.255.255",
		"198.51.100.1", "203.0.113.1", "224.0.0.1", "225.1.2.3", "239.255.255.255",
		"240.1.0.1", "241.1.2.3", "255.255.255.255", "::ffff:127.0.0.1", "::ffff:241.1.2.3",
		"::", "::1", "64:ff9b::808:808", "1fff::1", "2001::1", "2001:1ff::1",
		"2001:db8::1", "2002::1", "4000::1", "fc00::1", "fdff::1", "fe80::1", "ff02::1",
	} {
		if isPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("accepted %s", s)
		}
	}
	for _, s := range []string{
		"1.1.1.1", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0",
		"192.0.1.1", "198.20.0.0", "223.255.255.255", "::ffff:8.8.8.8",
		"2000::", "2001:200::1", "2001:db9::1", "2003::1", "2606:4700::1111", "3fff::1",
	} {
		if !isPublicIP(netip.MustParseAddr(s)) {
			t.Errorf("rejected %s", s)
		}
	}
}

func TestPublicOnlyNetwork(t *testing.T) {
	d := LocalDialer{PublicOnly: true}
	for _, network := range []string{"udp", "udp4", "udp6", "unix", "ip", ""} {
		if _, err := d.DialContext(t.Context(), network, ""); !errors.Is(err, errors.ErrUnsupported) {
			t.Errorf("%q: %v", network, err)
		}
	}

	const addr = "memory.test:443"
	mds := &MemoryDialers{Map: xsync.NewMap[string, *MemoryDialer]()}
	mds.Store(addr, &MemoryDialer{Address: addr})
	mls := xsync.NewMap[string, *MemoryListener]()
	ml := &MemoryListener{Address: addr}
	defer ml.Close()
	mls.Store(addr, ml)
	for _, tt := range []struct {
		ctx     context.Context
		address string
	}{
		{t.Context(), "240.1.0.1:443"},
		{t.Context(), "[::ffff:240.1.0.1]:443"},
		{MemoryDialersWith(t.Context(), mds), addr},
		{context.WithValue(t.Context(), DialerMemoryListenersContextKey, mls), addr},
	} {
		_, err := d.DialContext(tt.ctx, "tcp", tt.address)
		if _, ok := errors.AsType[net.InvalidAddrError](err); !ok {
			t.Errorf("%s: %v", tt.address, err)
		}
	}
}

func TestPublicOnlyCandidates(t *testing.T) {
	r := &DnsResolver{
		Client: &fastdns.Client{},
		Cache:  lru.NewTTLCache[DnsResolverCacheKey, []netip.Addr](32),
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // Never open a socket, even if a policy check regresses.
	for _, tt := range []struct {
		name string
		d    LocalDialer
		ips  []string
		want string
	}{
		{"disabled IPv6", LocalDialer{DisableIPv6: true}, []string{"1.1.1.1", "fc00::1"}, "fc00::1"},
		{"IPv4 fallback", LocalDialer{PreferIPv6: true}, []string{"10.0.0.1", "2606:4700::1111"}, "10.0.0.1"},
		{"outside parallel batch", LocalDialer{Concurrency: 2}, []string{"1.1.1.1", "8.8.8.8", "225.0.0.1"}, "225.0.0.1"},
		{"mapped", LocalDialer{}, []string{"8.8.8.8", "::ffff:192.168.0.1"}, "::ffff:192.168.0.1"},
	} {
		var ips []netip.Addr
		for _, s := range tt.ips {
			ips = append(ips, netip.MustParseAddr(s))
		}
		r.Cache.Set(DnsResolverCacheKey{Host: "mixed.test"}, ips, time.Hour)
		tt.d.DnsResolver, tt.d.PublicOnly = r, true
		if _, err := tt.d.DialContext(ctx, "tcp", "mixed.test:443"); err != net.InvalidAddrError("non-public address is rejected: "+tt.want) {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

func TestPublicOnlyDial(t *testing.T) {
	d := LocalDialer{PublicOnly: true, DnsResolver: &DnsResolver{}, Concurrency: 2}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, parallel := range []bool{false, true} {
		dial := d.dialSerial
		if parallel {
			dial = d.dialParallel
		}
		ips := []netip.Addr{netip.MustParseAddr("::ffff:169.254.169.254")}
		if _, err := dial(ctx, "tcp", "", ips, 443, nil); err != net.InvalidAddrError("non-public address is rejected: 169.254.169.254") {
			t.Errorf("parallel=%t: %v", parallel, err)
		}
	}

	// A mismatched bind address distinguishes passing policy from an actual dial.
	for _, tt := range []struct {
		network, address, bind  string
		publicOnly, forbidLocal bool
		want                    string
	}{
		{"tcp4", "1.1.1.1:443", "::1", true, false, "bind address family mismatched"},
		{"tcp6", "[2606:4700::1111]:443", "127.0.0.1", true, false, "bind address family mismatched"},
		{"tcp", "169.254.169.254:80", "::1", true, false, "non-public address is rejected"},
		{"tcp6", "[::1]:443", "127.0.0.1", true, false, "non-public address is rejected"},
		{"tcp", "169.254.169.254:80", "::1", false, true, "bind address family mismatched"},
		{"tcp", "127.0.0.1:22", "::1", false, false, "bind address family mismatched"},
		{"tcp", "127.0.0.1:22", "::1", false, true, "intranet address is rejected"},
		{"tcp", "10.0.0.1:22", "::1", false, true, "intranet address is rejected"},
	} {
		d.Interface, d.PublicOnly, d.ForbidLocalAddr = tt.bind, tt.publicOnly, tt.forbidLocal
		if _, err := d.DialContext(ctx, tt.network, tt.address); err == nil || !strings.HasPrefix(err.Error(), tt.want) {
			t.Errorf("%s: got %v, want %s", tt.address, err, tt.want)
		}
	}
}
