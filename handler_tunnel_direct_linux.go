//go:build linux

package main

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

func directPlatformInterface(ifi net.Interface, primary bool) bool {
	return linuxDirectInterface("/sys/class/net", ifi, primary, linuxDirectDriver)
}

func linuxDirectInterface(root string, ifi net.Interface, primary bool, driver func(string) string) bool {
	path := filepath.Join(root, ifi.Name)
	if ifi.Flags&net.FlagPointToPoint != 0 {
		if !primary {
			return false
		}
		kind, err := os.ReadFile(filepath.Join(path, "type"))
		return err == nil && strings.TrimSpace(string(kind)) == strconv.Itoa(unix.ARPHRD_PPP)
	}
	// A standalone veth can be the container's only LAN even with a TUN default.
	switch driver(ifi.Name) {
	case "tun", "dummy", "vxlan":
		return false
	case "openvswitch":
		return true
	}
	if primary {
		return true
	}
	if info, err := os.Stat(filepath.Join(path, "bridge")); err != nil || !info.IsDir() {
		return true
	}
	ports, err := os.ReadDir(filepath.Join(path, "brif"))
	if err != nil {
		return true
	}
	for _, p := range ports {
		switch driver(p.Name()) {
		case "veth", "tun", "dummy": // The tun driver also implements TAP.
		default: // Unknown ports may carry real LAN traffic.
			return true
		}
	}
	return false
}

// iflink also differs from ifindex on VLANs. Ask the driver instead.
func linuxDirectDriver(name string) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)
	info, err := unix.IoctlGetEthtoolDrvinfo(fd, name)
	if err != nil {
		return ""
	}
	return unix.ByteSliceToString(info.Driver[:])
}
