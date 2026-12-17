//go:build linux

package metricsdocker

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Real SO_PEERCRED: the peer of a connection to a socket this process listens
// on is this process. Local still refuses it (not dockerd) using the real /proc.
func TestRealPeerCredentials(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "pc")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		if c, err := l.Accept(); err == nil {
			defer c.Close()
			buf := make([]byte, 1)
			c.Read(buf)
		}
	}()
	c, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	pid, err := peerPID(c.(*net.UnixConn))
	if err != nil || pid != os.Getpid() {
		t.Fatalf("peer pid %d, %v; want %d", pid, err, os.Getpid())
	}
	if Local("/proc", peerPID, c.(*net.UnixConn)) == nil {
		t.Fatal("a non-dockerd peer was accepted as local")
	}
}
