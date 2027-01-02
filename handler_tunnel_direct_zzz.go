//go:build !darwin && !linux && !windows

package main

import "net"

func directPlatformInterface(ifi net.Interface, primary bool) bool {
	return ifi.Flags&net.FlagPointToPoint == 0
}
