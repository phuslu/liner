//go:build !darwin && !linux && !windows

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"os/user"
	"syscall"
	"time"
)

func sshSignalByName(name string) (os.Signal, bool) {
	switch name {
	case "INT":
		return os.Interrupt, true
	case "KILL":
		return os.Kill, true
	}
	return nil, false
}

type ListenConfig struct {
	ReusePort   bool
	FastOpen    bool
	DeferAccept bool
	Transparent bool
}

func (ln ListenConfig) Listen(ctx context.Context, network, address string) (net.Listener, error) {
	return net.Listen(network, address)
}

func (ln ListenConfig) ListenPacket(ctx context.Context, network, address string) (net.PacketConn, error) {
	laddr, err := net.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, err
	}

	return net.ListenUDP(network, laddr)
}

type DailerController struct {
	Interface   string
	Transparent bool
}

func (dc DailerController) Control(network, address string, c syscall.RawConn) error {
	if dc.Transparent {
		return errors.ErrUnsupported
	}
	return nil
}

type TCPInfo struct{}

func (tcpinfo *TCPInfo) RTT() time.Duration {
	return 0
}

func (ci *ConnOps) GetTcpInfo() (*TCPInfo, error) {
	return nil, errors.ErrUnsupported
}

func (ci *ConnOps) GetOriginalDST() (addrport netip.AddrPort, err error) {
	return netip.AddrPort{}, errors.ErrUnsupported
}

func (ci *ConnOps) SetTcpCongestion(name string, values ...any) error {
	return errors.ErrUnsupported
}

func (ci *ConnOps) setTcpNotsentLowat(n int) error {
	return errors.ErrUnsupported
}

func (ci *ConnOps) setTcpMaxPacingRate(rate int) error {
	return errors.ErrUnsupported
}

func tunMeshLocalRoutes(ifis []net.Interface) ([]tunMeshSubnet, error) {
	return nil, errors.ErrUnsupported
}

func tunMeshBypass(name string, ip netip.Addr) (func() error, error) {
	return nil, errors.ErrUnsupported
}

func tunMeshDNS(name string, ip netip.Addr) (func() error, error) {
	return nil, errors.ErrUnsupported
}

func ConfigureTunInterface(name string, addressPrefix netip.Prefix, routePrefixes []netip.Prefix, metric int, bypassPrefixes []netip.Prefix, meshRoutes ...netip.Prefix) (func(), error) {
	return nil, errors.ErrUnsupported
}

func SetProcessName(name string) error {
	return errors.ErrUnsupported
}

func KillPid(pid int, sig syscall.Signal) error {
	return errors.ErrUnsupported
}

func GetLinerUINotifyFile() (*os.File, error) {
	return nil, errors.ErrUnsupported
}

func RedirectOutputToFile(filename string, flag int) error {
	return errors.ErrUnsupported
}

func AppendSetSidToSysProcAttr(old *syscall.SysProcAttr, uid, gid int) *syscall.SysProcAttr {
	return old
}

func AppendCredentialToSysProcAttr(old *syscall.SysProcAttr, u *user.User) (*syscall.SysProcAttr, error) {
	return nil, errors.ErrUnsupported
}
