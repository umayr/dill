//go:build !linux

package metricsdocker

import (
	"errors"
	"net"
)

// Peer credentials are not trusted off Linux, so locality is never proven.
func peerPID(*net.UnixConn) (int, error) { return 0, errors.New("native locality requires Linux") }
