package web

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestAudit25e_ProxyProtocol_SilentPeerDoesNotHoldAccept: with
// proxy_protocol a connection of a trusted proxy that sends nothing does
// not hold the listener. The header is read on the goroutine of its own
// connection, never in the accept loop, so the next connection is served
// at once and still gets the address its header gives (finding E-28).
func TestAudit25e_ProxyProtocol_SilentPeerDoesNotHoldAccept(t *testing.T) {
	t.Parallel()
	l := startLive(t, func(c *Config) { c.ProxyProtocol, c.TrustedProxies = true, []string{"127.0.0.1"} })
	silent, err := (&net.Dialer{}).DialContext(context.Background(), "tcp", l.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	time.Sleep(200 * time.Millisecond) // the silent connection is accepted first
	start := time.Now()
	status, err := proxyDial(t, l, []byte("PROXY TCP4 203.0.113.9 192.0.2.1 40000 8443\r\n"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK || elapsed > 2*time.Second {
		t.Fatalf("a connection with a header was served after %v (status %d): the accept loop waited for the header of a silent connection",
			elapsed.Round(100*time.Millisecond), status)
	}
	if got := l.app.client.String(); got != "203.0.113.9" {
		t.Fatalf("client %s, want the address of the header", got)
	}
}
