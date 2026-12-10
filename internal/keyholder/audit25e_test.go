package keyholder

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// audit25eServer is a TLS stand-in for the Keyholder that answers with raw
// bytes, so that a test can send answers the regular stand-in (khtest)
// never produces: a body that breaks off, an answer that never comes.
type audit25eServer struct {
	addr string
	pin  [32]byte
	reqs atomic.Int64 // HTTP requests that reached the server
}

// audit25eStart serves until the test ends; answer runs on every
// connection once the whole request has been read.
func audit25eStart(t *testing.T, answer func(net.Conn)) *audit25eServer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "keyholder.example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"keyholder.example.org"},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &audit25eServer{addr: ln.Addr().String(), pin: sha256.Sum256(der)}
	conf := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := tls.Server(c, conf)
				_ = tc.SetDeadline(time.Now().Add(20 * time.Second))
				if tc.HandshakeContext(context.Background()) != nil {
					return
				}
				req, err := http.ReadRequest(bufio.NewReader(tc))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				s.reqs.Add(1)
				answer(tc)
			}()
		}
	}()
	return s
}

// client is a client of the stand-in with the given slot timeout.
func (s *audit25eServer) client(t *testing.T, timeout time.Duration) *Client {
	t.Helper()
	c, err := New(Config{URL: "https://" + s.addr + "/k", ID: "slot-01", Key: bytes.Repeat([]byte{7}, 32), Fingerprint: s.pin, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// TestAudit25e_Refusal_CutBodyIsFinal: an answer other than a release is
// final even when its body breaks off. Obtain asks once and reports the
// refusal, or the clock difference, from the status and the Date header,
// and Probe still reads the Keyholder clock. Only a release whose body
// breaks off is a connection lost after the request was sent, retried at
// most MaxSentRetries times (SPEC §16.3; finding E-14).
func TestAudit25e_Refusal_CutBodyIsFinal(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		status   string        // status line of the answer
		skew     time.Duration // how far the Date of the answer is ahead
		code     string        // code of the Obtain error
		attempts int           // requests Obtain makes
	}{
		{name: "refused", status: "404 Not Found", code: CodeRefused, attempts: 1},
		{name: "clock_skew", status: "404 Not Found", skew: 3 * time.Minute, code: CodeClockSkew, attempts: 1},
		{name: "other_status", status: "503 Service Unavailable", code: CodeRefused, attempts: 1},
		{name: "release", status: "200 OK", code: CodeConnect, attempts: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := audit25eStart(t, func(c net.Conn) {
				date := time.Now().Add(tc.skew).UTC().Format(http.TimeFormat)
				_, _ = io.WriteString(c, "HTTP/1.1 "+tc.status+"\r\nDate: "+date+"\r\nContent-Length: 64\r\n\r\nshort")
			})
			c := srv.client(t, 2*time.Second)
			attempts := 0
			fetch := func(ctx context.Context) ([]byte, error) { attempts++; return c.Fetch(ctx) }
			p := Policy{FirstPause: time.Millisecond, MaxPause: time.Millisecond, MaxSentRetries: 2, Sleep: func(context.Context, time.Duration) error { return nil }}
			_, err := Obtain(context.Background(), fetch, p)
			var ke *Error
			if !errors.As(err, &ke) {
				t.Fatalf("Obtain = %v", err)
			}
			if ke.Code != tc.code || !ke.Sent || attempts != tc.attempts || srv.reqs.Load() != int64(tc.attempts) {
				t.Fatalf("Obtain = %q (sent %v) after %d attempts, %d requests at the server; want %q after %d",
					ke.Code, ke.Sent, attempts, srv.reqs.Load(), tc.code, tc.attempts)
			}
			if tc.code == CodeConnect {
				return
			}
			if ke.ServerTime.IsZero() {
				t.Fatal("the Date of the refusal is lost")
			}
			skew, err := c.Probe(context.Background())
			if err != nil || absDuration(skew-tc.skew) > 2*time.Second {
				t.Fatalf("Probe = %s, %v; want about %s", skew, err, tc.skew)
			}
		})
	}
}

// TestAudit25e_Context_EndsExchange: a context that ends after the request
// was sent ends the exchange of Fetch and Probe at once with the context
// error, while the Keyholder (or a host on the path) keeps the connection
// open; the slot timeout is not waited for, so shutdown and reload are not
// held up by it (finding E-15).
func TestAudit25e_Context_EndsExchange(t *testing.T) {
	t.Parallel()
	const slotTimeout = 10 * time.Second
	for _, tc := range []struct {
		name     string
		probe    bool
		deadline time.Duration // 0: canceled once the request has arrived
		want     error
	}{
		{name: "fetch_cancel", want: context.Canceled},
		{name: "probe_cancel", probe: true, want: context.Canceled},
		{name: "fetch_deadline", deadline: 2 * time.Second, want: context.DeadlineExceeded},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			hold := make(chan struct{})
			t.Cleanup(func() { close(hold) })
			srv := audit25eStart(t, func(net.Conn) { <-hold })
			c := srv.client(t, slotTimeout)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tc.deadline > 0 {
				var stop context.CancelFunc
				ctx, stop = context.WithTimeout(ctx, tc.deadline)
				defer stop()
			} else {
				go func() {
					for srv.reqs.Load() == 0 && ctx.Err() == nil {
						time.Sleep(5 * time.Millisecond)
					}
					cancel()
				}()
			}
			start := time.Now()
			var err error
			if tc.probe {
				_, err = c.Probe(ctx)
			} else {
				_, err = c.Fetch(ctx)
			}
			if el := time.Since(start); el > slotTimeout/2 || !errors.Is(err, tc.want) || srv.reqs.Load() != 1 {
				t.Fatalf("returned after %v with %v (%d requests at the server); want %v before the slot timeout of %v",
					el.Round(100*time.Millisecond), err, srv.reqs.Load(), tc.want, slotTimeout)
			}
		})
	}
}
