package keyholder_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"aldap/internal/keyholder"
	"aldap/internal/keyholder/khtest"
)

var testKey = bytes.Repeat([]byte{7}, 32)

const testSecret = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80="

func client(t *testing.T, srv *khtest.Server) *keyholder.Client {
	t.Helper()
	c, err := keyholder.New(keyholder.Config{URL: srv.URL(), ID: "slot-01", Key: testKey, Fingerprint: srv.Fingerprint(), Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func code(err error) string {
	var ke *keyholder.Error
	if errors.As(err, &ke) {
		return ke.Code
	}
	return ""
}

// TestFetch_Release covers TESTING 57 (success).
func TestFetch_Release(t *testing.T) {
	t.Parallel()
	srv := khtest.Start(t, "slot-01", testKey, []byte(testSecret))
	got, err := client(t, srv).Fetch(context.Background())
	if err != nil || string(got) != testSecret {
		t.Fatalf("Fetch = %q, %v", got, err)
	}
	if srv.Releases() != 1 {
		t.Fatalf("releases = %d", srv.Releases())
	}
}

// TestFetch_WrongFingerprint covers TESTING 57: no request is sent.
func TestFetch_WrongFingerprint(t *testing.T) {
	t.Parallel()
	srv := khtest.Start(t, "slot-01", testKey, []byte(testSecret))
	fp := srv.Fingerprint()
	fp[0] ^= 1
	c, err := keyholder.New(keyholder.Config{URL: srv.URL(), ID: "slot-01", Key: testKey, Fingerprint: fp, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Fetch(context.Background())
	if code(err) != keyholder.CodeFingerprint {
		t.Fatalf("Fetch = %v", err)
	}
	var ke *keyholder.Error
	if errors.As(err, &ke) && (ke.Sent || ke.Transport()) {
		t.Fatal("a fingerprint mismatch must be final and unsent")
	}
	if _, err := c.Probe(context.Background()); code(err) != keyholder.CodeFingerprint {
		t.Fatalf("Probe = %v", err)
	}
	if srv.Requests() != 0 {
		t.Fatalf("%d requests reached the server", srv.Requests())
	}
}

// TestFetch_Refused covers TESTING 57: a 404 is final.
func TestFetch_Refused(t *testing.T) {
	t.Parallel()
	srv := khtest.Start(t, "slot-01", testKey, []byte(testSecret))
	srv.SetMode(khtest.Refuse)
	c := client(t, srv)
	retries := 0
	p := keyholder.DefaultPolicy()
	p.Sleep = func(context.Context, time.Duration) error { retries++; return nil }
	_, err := keyholder.Obtain(context.Background(), c.Fetch, p)
	if code(err) != keyholder.CodeRefused || retries != 0 || srv.Requests() != 1 {
		t.Fatalf("Obtain = %v, retries %d, requests %d", err, retries, srv.Requests())
	}
	// A wrong slot key or id is refused the same way.
	other, err := keyholder.New(keyholder.Config{URL: srv.URL(), ID: "slot-02", Key: testKey, Fingerprint: srv.Fingerprint()})
	if err != nil {
		t.Fatal(err)
	}
	srv.SetMode(khtest.Release)
	if _, err := other.Fetch(context.Background()); code(err) != keyholder.CodeRefused {
		t.Fatalf("unknown id = %v", err)
	}
}

func TestFetch_ClockSkew(t *testing.T) {
	t.Parallel()
	srv := khtest.Start(t, "slot-01", testKey, []byte(testSecret))
	srv.SetSkew(3 * time.Minute)
	c := client(t, srv)
	_, err := c.Fetch(context.Background())
	var ke *keyholder.Error
	if !errors.As(err, &ke) || ke.Code != keyholder.CodeClockSkew || ke.ServerTime.IsZero() || !ke.Sent {
		t.Fatalf("Fetch = %#v", err)
	}
	skew, err := c.Probe(context.Background())
	if err != nil || skew < 170*time.Second || skew > 190*time.Second {
		t.Fatalf("Probe = %s, %v", skew, err)
	}
	if srv.Releases() != 0 {
		t.Fatal("the probe released the secret")
	}
	srv.SetSkew(0)
	if skew, err := c.Probe(context.Background()); err != nil || skew > 2*time.Second || skew < -2*time.Second {
		t.Fatalf("Probe in sync = %s, %v", skew, err)
	}
}

// TestFetch_Transport covers TESTING 57: transport failures are retried
// with a growing pause; after a request was sent at most twice.
func TestFetch_Transport(t *testing.T) {
	t.Parallel()
	srv := khtest.Start(t, "slot-01", testKey, []byte(testSecret))
	srv.SetMode(khtest.Drop)
	c := client(t, srv)
	_, err := c.Fetch(context.Background())
	var ke *keyholder.Error
	if !errors.As(err, &ke) || ke.Code != keyholder.CodeConnect || !ke.Sent || !ke.Transport() {
		t.Fatalf("dropped = %#v", err)
	}
	var pauses []time.Duration
	p := keyholder.DefaultPolicy()
	p.Sleep = func(_ context.Context, d time.Duration) error { pauses = append(pauses, d); return nil }
	p.OnRetry = func(*keyholder.Error, time.Duration) {}
	before := srv.Requests()
	if _, err := keyholder.Obtain(context.Background(), c.Fetch, p); code(err) != keyholder.CodeConnect {
		t.Fatalf("Obtain = %v", err)
	}
	if got := srv.Requests() - before; got != 3 || len(pauses) != 2 {
		t.Fatalf("sent requests %d, pauses %v; want 3 and 2", got, pauses)
	}

	// Nothing listening: not sent, retried until it works.
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	dead, err := keyholder.New(keyholder.Config{URL: "https://" + addr + "/k", ID: "slot-01", Key: testKey, Fingerprint: srv.Fingerprint(), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dead.Fetch(context.Background()); !errors.As(err, &ke) || ke.Code != keyholder.CodeConnect || ke.Sent {
		t.Fatalf("closed port = %#v", err)
	}
	pauses = nil
	calls := 0
	srv.SetMode(khtest.Release)
	fetch := func(ctx context.Context) ([]byte, error) {
		calls++
		if calls < 5 {
			return dead.Fetch(ctx)
		}
		return c.Fetch(ctx)
	}
	got, err := keyholder.Obtain(context.Background(), fetch, p)
	if err != nil || string(got) != testSecret {
		t.Fatalf("Obtain after outage = %q, %v", got, err)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second}
	if len(pauses) != len(want) {
		t.Fatalf("pauses %v", pauses)
	}
	for i := range want {
		if pauses[i] != want[i] {
			t.Fatalf("pauses %v, want %v", pauses, want)
		}
	}
}

func TestObtain_PauseCapAndCancel(t *testing.T) {
	t.Parallel()
	transport := &keyholder.Error{Code: keyholder.CodeTLS}
	var pauses []time.Duration
	p := keyholder.Policy{FirstPause: time.Second, MaxPause: 3 * time.Second, MaxSentRetries: 2, Sleep: func(_ context.Context, d time.Duration) error {
		pauses = append(pauses, d)
		if len(pauses) == 5 {
			return context.Canceled
		}
		return nil
	}}
	_, err := keyholder.Obtain(context.Background(), func(context.Context) ([]byte, error) { return nil, transport }, p)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Obtain = %v", err)
	}
	if pauses[2] != 3*time.Second || pauses[4] != 3*time.Second {
		t.Fatalf("pauses not capped: %v", pauses)
	}
	plain := errors.New("other")
	if _, err := keyholder.Obtain(context.Background(), func(context.Context) ([]byte, error) { return nil, plain }, keyholder.Policy{}); !errors.Is(err, plain) {
		t.Fatalf("non-keyholder error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p = keyholder.DefaultPolicy()
	p.Sleep = nil
	p.FirstPause = time.Hour
	if _, err := keyholder.Obtain(ctx, func(context.Context) ([]byte, error) { return nil, transport }, p); !errors.Is(err, context.Canceled) {
		t.Fatalf("Obtain with canceled context = %v", err)
	}
}

// TestProtocolVectors pins the wire format to values computed with the
// reference implementation of the Keyholder protocol.
func TestProtocolVectors(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	raw := make([]byte, 16)
	for i := range raw {
		raw[i] = byte(i)
	}
	nonce := base64.StdEncoding.EncodeToString(raw)
	const ts = int64(1767225600)
	if got := keyholder.Sign(key, "slot-01", ts, nonce, "/k"); got != "weJKfsAw+m6pWQyH+ZlfpD61uX2dRaP0Q9IncT5Ob8s=" {
		t.Fatalf("Sign = %s", got)
	}
	body := `{"ct": "sD80b93TUmAnW3LE6AO6UTcynS0xnwZDdZaEc/o5Q18ylfyW3LcxWTTnqMKs8l0VmWJ05M5EzfnXW8if", "iv": "ZGVmZ2hpamtsbW5v"}`
	got, err := keyholder.Open(key, "slot-01", ts, nonce, []byte(body))
	if err != nil || string(got) != testSecret {
		t.Fatalf("Open = %q, %v", got, err)
	}
	// Every bound field changes the result.
	for name, f := range map[string]func() error{
		"id": func() error { _, err := keyholder.Open(key, "slot-02", ts, nonce, []byte(body)); return err },
		"ts": func() error { _, err := keyholder.Open(key, "slot-01", ts+1, nonce, []byte(body)); return err },
		"nonce": func() error {
			_, err := keyholder.Open(key, "slot-01", ts, "AAAAAAAAAAAAAAAAAAAAAA==", []byte(body))
			return err
		},
		"key": func() error { _, err := keyholder.Open(testKey, "slot-01", ts, nonce, []byte(body)); return err },
		"ct": func() error {
			_, err := keyholder.Open(key, "slot-01", ts, nonce, []byte(strings.Replace(body, "sD80", "sD81", 1)))
			return err
		},
		"json": func() error { _, err := keyholder.Open(key, "slot-01", ts, nonce, []byte("{")); return err },
		"iv": func() error {
			_, err := keyholder.Open(key, "slot-01", ts, nonce, []byte(`{"ct":"AA==","iv":"AA=="}`))
			return err
		},
		"b64": func() error {
			_, err := keyholder.Open(key, "slot-01", ts, nonce, []byte(`{"ct":"!","iv":"ZGVmZ2hpamtsbW5v"}`))
			return err
		},
	} {
		if code(f()) != keyholder.CodeResponse {
			t.Errorf("%s: altered answer opened", name)
		}
	}
}

func TestParseKey(t *testing.T) {
	t.Parallel()
	b64 := base64.StdEncoding.EncodeToString(testKey)
	tests := []struct {
		name, in string
		want     []byte
	}{
		{"base64", b64, testKey},
		{"base64_blanks", " " + b64[:10] + "\n" + b64[10:] + " \n", testKey},
		{"base64_no_padding", strings.TrimRight(b64, "="), testKey},
		{"hex", strings.Repeat("07", 32), testKey},
		{"hex_upper", strings.Repeat("0A", 32), bytes.Repeat([]byte{10}, 32)},
		{"url_safe", strings.Repeat("-_-_", 11), mustHex(t, strings.Repeat("fbffbf", 11))},
		{"short", "AAAA", nil},
		{"short_hex", "0707", nil},
		{"bad", strings.Repeat("!", 44), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := keyholder.ParseKey([]byte(tt.in))
			if tt.want == nil {
				if err == nil {
					t.Fatal("accepted")
				}
				if strings.Contains(err.Error(), tt.in) {
					t.Fatal("error reveals the key")
				}
				return
			}
			if err != nil || !bytes.Equal(got, tt.want) {
				t.Fatalf("ParseKey = %x, %v", got, err)
			}
		})
	}
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNew_Errors(t *testing.T) {
	t.Parallel()
	for _, u := range []string{"http://h/k", "https:///k", "https://u@h/k", "https://h/k?x", "https://h/k#f", "https://h:0/k", "https://h:70000/k", "https://h/k%20", "::"} {
		if _, err := keyholder.New(keyholder.Config{URL: u, ID: "slot-01", Key: testKey}); code(err) != keyholder.CodeURL {
			t.Errorf("New(%q) = %v", u, err)
		}
	}
	if _, err := keyholder.New(keyholder.Config{URL: "https://h/k", ID: "slot-01", Key: testKey[:31]}); err == nil {
		t.Error("short key accepted")
	}
	c, err := keyholder.New(keyholder.Config{URL: "https://keyholder.example.org", ID: "slot-01", Key: testKey})
	if err != nil || c == nil {
		t.Fatalf("New without path = %v", err)
	}
}

func TestError_Messages(t *testing.T) {
	t.Parallel()
	seen := map[string]bool{}
	for _, e := range []*keyholder.Error{
		{Code: keyholder.CodeURL}, {Code: keyholder.CodeConnect}, {Code: keyholder.CodeConnect, Sent: true},
		{Code: keyholder.CodeTLS}, {Code: keyholder.CodeFingerprint}, {Code: keyholder.CodeRefused},
		{Code: keyholder.CodeClockSkew}, {Code: keyholder.CodeResponse},
	} {
		msg := e.Error()
		if seen[msg] || !strings.HasPrefix(msg, "keyholder: ") {
			t.Errorf("message %q", msg)
		}
		seen[msg] = true
	}
}

// TestFetch_TLSFailure: a server that is not TLS fails the handshake.
func TestFetch_TLSFailure(t *testing.T) {
	t.Parallel()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			_ = c.Close()
		}
	}()
	c, err := keyholder.New(keyholder.Config{URL: "https://" + ln.Addr().String() + "/k", ID: "slot-01", Key: testKey, Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Fetch(context.Background())
	var ke *keyholder.Error
	if !errors.As(err, &ke) || ke.Code != keyholder.CodeTLS || ke.Sent {
		t.Fatalf("plain server = %#v", err)
	}
}
