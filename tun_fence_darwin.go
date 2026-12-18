package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func acquireTunFence() (*os.File, error) {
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

func tunFence(device string, routes ...string) error {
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
	return darwinTunFence(device, routes, run)
}

func darwinTunFence(device string, routes []string, run func(string, ...string) (string, error)) error {
	const anchor = "com.apple/liner"
	if device == "release" {
		_, err := run("", "-a", anchor, "-F", "rules")
		return err
	}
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
	if _, err := run(rules.String(), "-a", anchor, "-f", "-"); err != nil {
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
