package main

import (
	"context"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

var (
	portsMu   sync.Mutex
	portsUsed = map[int]bool{}
)

// The ports of freePort lie below the range the kernel gives to a listener
// on port 0 and to outgoing connections (32768 on Linux, 49152 elsewhere),
// so a fixture started later never takes one of them.
const (
	portsFrom  = 20000
	portsCount = 12000
)

// freePort returns a loopback TCP port nothing listens on, never the same
// one twice within the test binary: two profiles of one configuration
// cannot collide. Nothing listens on the port when it is returned, so it
// also serves as a dead upstream address.
func freePort(t *testing.T) int {
	t.Helper()
	portsMu.Lock()
	defer portsMu.Unlock()
	for range 1000 {
		port := portsFrom + rand.IntN(portsCount)
		if portsUsed[port] {
			continue
		}
		portsUsed[port] = true
		ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			continue // taken by another program
		}
		_ = ln.Close()
		return port
	}
	t.Fatal("no unused loopback port")
	return 0
}

func TestFreePort_Unique(t *testing.T) {
	seen := map[int]bool{}
	for range 200 {
		p := freePort(t)
		if seen[p] {
			t.Fatalf("port %d returned twice", p)
		}
		seen[p] = true
	}
}

// ipcPath returns a socket path in a fresh short directory: t.TempDir can
// exceed the 104/108-byte sun_path limit of unix sockets.
func ipcPath(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "aldap")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "aldap.sock")
}
