//go:build !darwin

package main

import (
	"errors"
	"golang.zx2c4.com/wireguard/tun"
	"os"
)

func tunFence(string) error { return errors.ErrUnsupported }

func lockTunFence() (*os.File, error) { return nil, errors.ErrUnsupported }

// tunNewBatchDevice returns the device unchanged; batched tun io is a
// darwin-only workaround for the BatchSize()==1 utun device. On linux the
// wireguard device already batches via vnethdr, on windows wintun uses a
// shared-memory ring.
func tunNewBatchDevice(device tun.Device) tun.Device {
	return device
}
