//go:build windows

package main

import (
	"net"

	"golang.org/x/sys/windows"
)

func directPlatformInterface(ifi net.Interface, primary bool) bool {
	if !primary && windowsDirectInternal(ifi.Name) {
		return false
	}
	// Go doesn't set FlagPointToPoint or FlagBroadcast on Wintun.
	if ifi.Flags&(net.FlagPointToPoint|net.FlagBroadcast) == net.FlagBroadcast {
		return true
	}
	row := windows.MibIfRow2{InterfaceIndex: uint32(ifi.Index)}
	if windows.GetIfEntry2Ex(windows.MibIfEntryNormalWithoutStatistics, &row) != nil {
		return ifi.Flags&net.FlagPointToPoint == 0
	}
	return windowsDirectType(ifi.Flags, primary, row.Type, row.AccessType)
}
