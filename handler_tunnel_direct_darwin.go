//go:build darwin

package main

import (
	"net"
	"strconv"
	"strings"
)

func directPlatformInterface(ifi net.Interface, primary bool) bool {
	prefix := strings.TrimRight(ifi.Name, "0123456789")
	n, err := strconv.ParseUint(ifi.Name[len(prefix):], 10, 32)
	if ifi.Flags&net.FlagPointToPoint != 0 {
		return primary && prefix == "ppp" && err == nil
	}
	if primary || err != nil {
		return true
	}
	switch prefix {
	case "bridge":
		return n < 100
	case "vmnet", "vboxnet", "vnic":
		return false
	}
	return true
}
