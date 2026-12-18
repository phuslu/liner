//go:build !darwin

package main

import (
	"context"
	"errors"
	"net/netip"
	"os"

	"golang.zx2c4.com/wireguard/tun"
)

func tunApplyFence(context.Context, string, ...string) error { return errors.ErrUnsupported }

func tunReleaseFence() error { return errors.ErrUnsupported }

func tunAcquireFenceLock() (*os.File, error) { return nil, errors.ErrUnsupported }

// tunNewBatchDevice returns the device unchanged; batched tun io is a
// darwin-only workaround for the BatchSize()==1 utun device. On linux the
// wireguard device already batches via vnethdr, on windows wintun uses a
// shared-memory ring.
func tunNewBatchDevice(device tun.Device) tun.Device {
	return device
}

func tunDefaultGateway() (netip.Addr, int) { return netip.Addr{}, 0 }
