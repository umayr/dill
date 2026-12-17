//go:build linux

package metricsdocker

import (
	"errors"
	"net"
	"syscall"
)

// peerPID returns the PID of the socket's peer as seen in this PID namespace;
// the kernel reports 0 when the peer is not visible.
func peerPID(c *net.UnixConn) (int, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *syscall.Ucred
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		cred, sockErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil || cred == nil {
		return 0, errors.New("peer credentials unavailable")
	}
	return int(cred.Pid), nil
}
