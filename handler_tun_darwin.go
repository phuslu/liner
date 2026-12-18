//go:build darwin

package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/tun"
)

// tunDeviceBatchSize is the number of packets exchanged with the utun fd in
// one recvmsg_x/sendmsg_x syscall.
const tunDeviceBatchSize = 128

// tunMsghdrX mirrors struct msghdr_x from XNU bsd/sys/socket.h, consumed by
// the private recvmsg_x/sendmsg_x syscalls. The kernel fills Datalen on
// receive and ignores it on send (packet sizes come from the iovecs).
type tunMsghdrX struct {
	Msg     unix.Msghdr
	Datalen uint64
}

// tunBatchDevice wraps the wireguard darwin tun device, whose Read and Write
// move a single packet per syscall (BatchSize() == 1). utun is a
// kernel-control datagram socket, so recvmsg_x/sendmsg_x can move a whole
// batch of packets per syscall instead.
type tunBatchDevice struct {
	tun.Device
	rawConn syscall.RawConn

	readMu   sync.Mutex
	readMsgs []tunMsghdrX
	readIovs []unix.Iovec

	writeMu   sync.Mutex
	writeMsgs []tunMsghdrX
	writeIovs []unix.Iovec
}

func tunNewBatchDevice(device tun.Device) tun.Device {
	file := device.File()
	if file == nil {
		return device
	}
	rawConn, err := file.SyscallConn()
	if err != nil {
		return device
	}
	return &tunBatchDevice{
		Device:    device,
		rawConn:   rawConn,
		readMsgs:  make([]tunMsghdrX, tunDeviceBatchSize),
		readIovs:  make([]unix.Iovec, tunDeviceBatchSize),
		writeMsgs: make([]tunMsghdrX, tunDeviceBatchSize),
		writeIovs: make([]unix.Iovec, tunDeviceBatchSize),
	}
}

func (d *tunBatchDevice) BatchSize() int {
	return tunDeviceBatchSize
}

func (d *tunBatchDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if offset < 4 {
		return d.Device.Read(bufs, sizes, offset)
	}
	d.readMu.Lock()
	defer d.readMu.Unlock()

	count := min(len(bufs), len(sizes), tunDeviceBatchSize)
	for i := 0; i < count; i++ {
		buf := bufs[i][offset-4:]
		d.readIovs[i].Base = &buf[0]
		d.readIovs[i].Len = uint64(len(buf))
		d.readMsgs[i] = tunMsghdrX{}
		d.readMsgs[i].Msg.Iov = &d.readIovs[i]
		d.readMsgs[i].Msg.Iovlen = 1
	}

	var n int
	var errno syscall.Errno
	err := d.rawConn.Read(func(fd uintptr) bool {
		var r1 uintptr
		for {
			r1, _, errno = unix.RawSyscall6(unix.SYS_RECVMSG_X, fd, uintptr(unsafe.Pointer(&d.readMsgs[0])), uintptr(count), 0, 0, 0)
			if errno != unix.EINTR {
				break
			}
		}
		if errno == unix.EAGAIN {
			return false
		}
		n = int(r1)
		return true
	})
	switch {
	case err != nil:
		return 0, err
	case errno != 0:
		return 0, os.NewSyscallError("recvmsg_x", errno)
	}
	for i := 0; i < n; i++ {
		if size := int(d.readMsgs[i].Datalen); size >= 4 {
			sizes[i] = size - 4
		} else {
			sizes[i] = 0
		}
	}
	return n, nil
}

func (d *tunBatchDevice) Write(bufs [][]byte, offset int) (int, error) {
	if offset < 4 {
		return d.Device.Write(bufs, offset)
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	sent := 0
	for sent < len(bufs) {
		count := min(len(bufs)-sent, tunDeviceBatchSize)
		for i := 0; i < count; i++ {
			buf := bufs[sent+i][offset-4:]
			buf[0] = 0x00
			buf[1] = 0x00
			buf[2] = 0x00
			switch buf[4] >> 4 {
			case 4:
				buf[3] = unix.AF_INET
			case 6:
				buf[3] = unix.AF_INET6
			default:
				return sent, unix.EAFNOSUPPORT
			}
			d.writeIovs[i].Base = &buf[0]
			d.writeIovs[i].Len = uint64(len(buf))
			d.writeMsgs[i] = tunMsghdrX{}
			d.writeMsgs[i].Msg.Iov = &d.writeIovs[i]
			d.writeMsgs[i].Msg.Iovlen = 1
		}

		var n int
		var errno syscall.Errno
		err := d.rawConn.Write(func(fd uintptr) bool {
			var r1 uintptr
			for {
				r1, _, errno = unix.RawSyscall6(unix.SYS_SENDMSG_X, fd, uintptr(unsafe.Pointer(&d.writeMsgs[0])), uintptr(count), 0, 0, 0)
				if errno != unix.EINTR {
					break
				}
			}
			if errno == unix.EAGAIN {
				return false
			}
			n = int(r1)
			return true
		})
		switch {
		case err != nil:
			return sent, err
		case errno == unix.ENOBUFS:
			// The utun interface queue is full and, unlike the socket-level
			// EAGAIN, draining it does not wake the write poller. Drop the
			// rest of the batch instead of stalling or killing the handler;
			// tcp recovers via retransmission.
			return len(bufs), nil
		case errno != 0:
			return sent, os.NewSyscallError("sendmsg_x", errno)
		case n <= 0:
			return sent, os.NewSyscallError("sendmsg_x", unix.EIO)
		}
		sent += n
	}
	return sent, nil
}

func darwinDefaultRoute(m *route.RouteMessage) bool {
	if m.Flags&(unix.RTF_IFSCOPE|unix.RTF_HOST) != 0 || len(m.Addrs) <= unix.RTAX_NETMASK {
		return false
	}
	for _, i := range []int{unix.RTAX_DST, unix.RTAX_NETMASK} {
		switch a := m.Addrs[i].(type) {
		case *route.Inet4Addr:
			if a.IP != [4]byte{} {
				return false
			}
		case *route.Inet6Addr:
			if a.IP != [16]byte{} {
				return false
			}
		default:
			if i == unix.RTAX_DST {
				return false
			}
		}
	}
	return true
}

// A bypass host may still select the old source IP. Read the kernel's
// unscoped default independently, including when no host has resolved yet.
func tunDefaultGateway() (netip.Addr, int) {
	b, err := route.FetchRIB(unix.AF_INET, unix.NET_RT_FLAGS, unix.RTF_GATEWAY)
	if err == nil {
		msgs, _ := route.ParseRIB(unix.NET_RT_FLAGS, b)
		for _, msg := range msgs {
			if m, ok := msg.(*route.RouteMessage); ok && darwinDefaultRoute(m) {
				if gw, ok := m.Addrs[unix.RTAX_GATEWAY].(*route.Inet4Addr); ok {
					return netip.AddrFrom4(gw.IP), m.Index
				}
			}
		}
	}
	return netip.Addr{}, 0
}

const tunFenceAnchor = "com.apple/liner"

func tunAcquireFenceLock() (*os.File, error) {
	owner, err := os.OpenFile("/var/run/liner-tun-fence.lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(owner.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		owner.Close()
		return nil, fmt.Errorf("acquire tun fence: %w", err)
	}
	return owner, nil
}

func tunApplyFence(ctx context.Context, device string, routes ...string) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	run := func(rules string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "/sbin/pfctl", args...)
		cmd.Stdin = strings.NewReader(rules)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	return darwinTunApplyFence(device, routes, run)
}

func tunReleaseFence() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	run := func(rules string, args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "/sbin/pfctl", args...)
		cmd.Stdin = strings.NewReader(rules)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	return darwinTunReleaseFence(run)
}

func darwinTunApplyFence(device string, routes []string, run func(string, ...string) (string, error)) error {
	var rules strings.Builder
	rules.WriteString(`pass out quick on lo0 all no state
pass out quick inet proto udp from any port 68 to any port 67 no state
pass out quick inet6 proto udp from any port 546 to any port 547 no state
pass out quick inet6 proto icmp6 icmp6-type { 133, 135, 136 } no state
`)
	if device != "" {
		if _, err := strconv.ParseUint(strings.TrimPrefix(device, "utun"), 10, 32); !strings.HasPrefix(device, "utun") || err != nil {
			return fmt.Errorf("invalid utun device %q", device)
		}
		rules.WriteString("pass out quick proto { tcp udp } from any to any port 53 user _mdnsresponder no state\n")
		allowed := []netip.Prefix{
			netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
			netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("224.0.0.0/24"),
			netip.MustParsePrefix("fc00::/7"), netip.MustParsePrefix("fe80::/10"),
		}
		seen := make(map[netip.Prefix]bool)
		for _, route := range routes {
			literal, ok := strings.CutPrefix(strings.TrimSpace(route), "-")
			if !ok {
				continue
			}
			literal = strings.TrimSpace(literal)
			prefix, err := netip.ParsePrefix(literal)
			if err != nil {
				ip, err := netip.ParseAddr(literal)
				if err != nil || ip.Zone() != "" {
					continue
				}
				ip = ip.Unmap()
				prefix = netip.PrefixFrom(ip, ip.BitLen())
			}
			prefix = prefix.Masked()
			if seen[prefix] {
				continue
			}
			for _, p := range allowed {
				if prefix.Bits() >= p.Bits() && p.Contains(prefix.Addr()) {
					fmt.Fprintf(&rules, "pass out quick from any to %s no state\n", prefix)
					seen[prefix] = true
					break
				}
			}
		}
		rules.WriteString("pass out quick on " + device + " all no state\npass out quick proto { tcp udp } from any to any user root no state\n")
	}
	rules.WriteString("block drop out quick all\n")
	if _, err := run(rules.String(), "-a", tunFenceAnchor, "-f", "-"); err != nil {
		return err
	}
	mainRules, err := run("", "-sr")
	if err != nil {
		return err
	}
	if !strings.Contains(mainRules, "anchor \"com.apple/*\"") {
		return fmt.Errorf("pf missing com.apple/* anchor")
	}
	info, err := run("", "-s", "info")
	if err == nil && !strings.Contains(info, "Status: Enabled") {
		_, err = run("", "-e")
	}
	return err
}

func darwinTunReleaseFence(run func(string, ...string) (string, error)) error {
	_, err := run("", "-a", tunFenceAnchor, "-F", "rules")
	return err
}
