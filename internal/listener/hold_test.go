package listener

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// holdHandler keeps every bind waiting until answer sends a result or the
// wait ends.
type holdHandler struct {
	fakeHandler
	held   chan struct{}
	answer chan Result
	mu     sync.Mutex
	cause  error
}

func newHoldHandler() *holdHandler {
	return &holdHandler{held: make(chan struct{}, 8), answer: make(chan Result)}
}

func (h *holdHandler) Bind(ctx context.Context, c *Conn, _ string, _ []byte) Result {
	hctx, stop := c.Hold(ctx)
	defer stop()
	h.held <- struct{}{}
	select {
	case r := <-h.answer:
		return r
	case <-hctx.Done():
		h.mu.Lock()
		h.cause = context.Cause(hctx)
		h.mu.Unlock()
		return Result{Code: ldap.LDAPResultInvalidCredentials}
	}
}

func (h *holdHandler) ended() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cause
}

// dialHold opens a raw connection of the transport.
func dialHold(t *testing.T, ts *testServer, transport string) net.Conn {
	t.Helper()
	d := &net.Dialer{}
	var nc net.Conn
	var err error
	if transport == TransportLDAPS {
		nc, err = (&tls.Dialer{NetDialer: d, Config: ts.clientTLS()}).DialContext(t.Context(), "tcp", ts.addr)
	} else {
		nc, err = d.DialContext(t.Context(), "tcp", ts.addr)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { nc.Close() })
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	return nc
}

// TestHold covers the wait of a bind for a person (SPEC §36.1): the idle
// timeout does not end it, what the client sends meanwhile is served
// after, and the client that leaves ends it.
func TestHold(t *testing.T) {
	for _, transport := range []string{TransportLDAP, TransportLDAPS} {
		t.Run(transport, func(t *testing.T) {
			h := newHoldHandler()
			ts := start(t, Config{Profile: "p", Transport: transport, Handler: h, IdleTimeout: 200 * time.Millisecond, FirstPacketTimeout: 200 * time.Millisecond})
			nc := dialHold(t, ts, transport)
			rd := bufio.NewReader(nc)
			send := func(b []byte) {
				t.Helper()
				if _, err := nc.Write(b); err != nil {
					t.Fatal(err)
				}
			}
			for id := int64(1); id <= 2; id++ {
				send(bindPacket(id, 3, "alice", "typed-password"))
				<-h.held
				if id == 1 {
					// Sent before the answer: it waits for its turn.
					send(extendedPacket(9, "1.3.6.1.4.1.4203.1.11.3"))
				}
				time.Sleep(500 * time.Millisecond)
				h.answer <- Success
				if m := readRaw(t, rd); m.ID != id || resultCode(t, m) != ldap.LDAPResultSuccess {
					t.Fatalf("answer %d = %+v", id, m)
				}
				if id == 1 {
					if m := readRaw(t, rd); m.ID != 9 {
						t.Fatalf("the request sent meanwhile: %+v", m)
					}
				}
			}
			send(bindPacket(3, 3, "alice", "typed-password"))
			<-h.held
			nc.Close()
			waitFor(t, func() bool { return h.ended() != nil })
			if err := h.ended(); !errors.Is(err, ErrClientGone) {
				t.Errorf("cause = %v, want ErrClientGone", err)
			}
			waitFor(t, func() bool { return ts.ConnCount() == 0 })
		})
	}
}

// TestHold_ForgetsRequest: while a person decides, the request as it came
// holds no password; the copy the handler got is the handler's to zero.
func TestHold_ForgetsRequest(t *testing.T) {
	const pw = "typed-password-of-alice"
	h := newHoldHandler()
	ts := start(t, Config{Profile: "p", Handler: h})
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	c := NewConn("1", "p", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10)})
	c.nc, c.rd, c.transport = server, bufio.NewReader(server), TransportLDAP
	raw := bindPacket(1, 3, "alice", pw)
	if !bytes.Contains(raw, []byte(pw)) {
		t.Fatal("the packet has no password")
	}
	done := make(chan bool, 1)
	go func() { done <- ts.handle(t.Context(), c, raw, false) }()
	<-h.held
	// The wait gave the bytes back: nobody else writes to them now.
	if bytes.Contains(raw, []byte(pw)) {
		t.Error("the request still holds the password while the person decides")
	}
	h.answer <- Success
	if m := readRaw(t, bufio.NewReader(client)); resultCode(t, m) != ldap.LDAPResultSuccess {
		t.Errorf("answer = %+v", m)
	}
	if !<-done {
		t.Error("the connection ended")
	}
}

// TestHold_Ends: a stop of the listener and a new transport end the wait
// at once and are not the client's doing.
func TestHold_Ends(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(t *testing.T, ts *testServer)
	}{
		{"shutdown", func(t *testing.T, ts *testServer) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			if err := ts.Shutdown(ctx); err != nil {
				t.Errorf("Shutdown = %v", err)
			}
		}},
		{"another transport", func(t *testing.T, ts *testServer) {
			t.Helper()
			tlsCfg, _ := serverTLS(t)
			if _, err := ts.Reconfigure(Config{Profile: "p", Transport: TransportLDAPS, TLS: tlsCfg, Handler: ts.h, Events: ts.ev}); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHoldHandler()
			ts := start(t, Config{Profile: "p", Handler: h})
			nc := dialHold(t, ts, TransportLDAP)
			rd := bufio.NewReader(nc)
			if _, err := nc.Write(bindPacket(1, 3, "alice", "pw")); err != nil {
				t.Fatal(err)
			}
			<-h.held
			from := time.Now()
			tc.end(t, ts)
			if m := readRaw(t, rd); m.ID != 1 || resultCode(t, m) != ldap.LDAPResultInvalidCredentials {
				t.Errorf("answer = %+v", m)
			}
			if err := h.ended(); !errors.Is(err, context.Canceled) || errors.Is(err, ErrClientGone) {
				t.Errorf("cause = %v", err)
			}
			if d := time.Since(from); d > 5*time.Second {
				t.Errorf("the wait ended after %s", d)
			}
		})
	}
}

// TestHold_NoSocket: a Conn made for a call without a connection waits
// with the context it got.
func TestHold_NoSocket(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	hctx, stop := NewConn("1", "p", &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10)}).Hold(ctx)
	if hctx.Err() != nil {
		t.Fatal(hctx.Err())
	}
	cancel()
	<-hctx.Done()
	stop()
}
