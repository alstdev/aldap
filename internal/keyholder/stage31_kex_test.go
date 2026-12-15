package keyholder

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

// TestKeyExchange_Keyholder covers TESTING.md 191–192 for the Keyholder
// client: it sets no curve list, so a server with Go's defaults negotiates
// X25519MLKEM768 with it.
func TestKeyExchange_Keyholder(t *testing.T) {
	t.Parallel()
	got := make(chan tls.CurveID, 1)
	srv := audit25eStart(t, func(c net.Conn) {
		if tc, ok := c.(*tls.Conn); ok {
			got <- tc.ConnectionState().CurveID
		}
		date := time.Now().UTC().Format(http.TimeFormat)
		_, _ = io.WriteString(c, "HTTP/1.1 404 Not Found\r\nDate: "+date+"\r\nContent-Length: 0\r\n\r\n")
	})
	c := srv.client(t, 2*time.Second)
	if _, err := c.Probe(context.Background()); err != nil {
		t.Fatalf("probe: %v", err)
	}
	select {
	case id := <-got:
		if id != tls.X25519MLKEM768 {
			t.Errorf("key exchange = %v, want X25519MLKEM768", id)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no connection reached the server")
	}
}
