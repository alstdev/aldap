// Package keyholder fetches the second half of the store key from a
// Keyholder service (SPEC §16.3).
//
// Keyholder releases a slot secret to a client that proves knowledge of
// the slot key; the key itself is never sent. The request is
// POST <path> {"id","ts","nonce","sig"} with
// sig = HMAC-SHA256(key, id "\n" ts "\n" nonce "\n" path); the answer
// {"ct","iv"} is AES-256-GCM under HKDF-SHA256(key, salt = nonce,
// info = "kh-resp-v1") with aad = id "\n" ts "\n" nonce. The server
// certificate is self-signed and pinned by its SHA-256 fingerprint, which
// is checked during the TLS handshake, before anything is sent. Every
// refusal is the same 404 with a Date header.
package keyholder

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"aldap/internal/ciphers"
)

// Protocol constants of Keyholder.
const (
	NonceBytes      = 16
	IVBytes         = 12
	MinKeyBytes     = 32
	MaxSkew         = 60 * time.Second
	MaxBodyBytes    = 1024
	MaxResponseSize = 4096
	responseInfo    = "kh-resp-v1"
)

// Error codes. None of them carries a key or a secret.
const (
	CodeURL         = "url"         // the address is not https://host[:port]/path
	CodeConnect     = "connect"     // no connection, or it broke during the exchange
	CodeTLS         = "tls"         // the TLS handshake failed
	CodeFingerprint = "fingerprint" // the certificate is not the pinned one; nothing was sent
	CodeRefused     = "refused"     // Keyholder answered 404
	CodeClockSkew   = "clock_skew"  // refused, and the clocks differ by more than MaxSkew
	CodeResponse    = "response"    // the answer does not open: not ours or altered
)

// Error is a failed fetch.
type Error struct {
	Code string
	// Sent reports that the request may have reached Keyholder, which
	// counts every release against a daily limit.
	Sent bool
	// ServerTime is the Date of the answer, when there was one.
	ServerTime time.Time
}

func (e *Error) Error() string {
	switch e.Code {
	case CodeConnect:
		if e.Sent {
			return "keyholder: connection lost after the request was sent"
		}
		return "keyholder: cannot connect"
	case CodeTLS:
		return "keyholder: TLS handshake failed"
	case CodeFingerprint:
		return "keyholder: certificate fingerprint does not match; nothing was sent"
	case CodeRefused:
		return "keyholder: request refused"
	case CodeClockSkew:
		return "keyholder: request refused; the clocks differ by more than 60 s"
	case CodeResponse:
		return "keyholder: answer does not open"
	default:
		return "keyholder: invalid address"
	}
}

// Transport reports a failure without an answer (SPEC §16.3: only these
// are retried).
func (e *Error) Transport() bool { return e.Code == CodeConnect || e.Code == CodeTLS }

// Config is one Keyholder slot.
type Config struct {
	URL         string
	ID          string
	Key         []byte // decoded slot key
	Fingerprint [32]byte
	Timeout     time.Duration
}

// Client talks to one Keyholder slot.
type Client struct {
	cfg  Config
	host string // host:port to dial
	name string // host name for SNI ("" for an address)
	path string
	// Dial and Now are replaced by tests.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	Now  func() time.Time
}

var pathPattern = regexp.MustCompile(`^/[A-Za-z0-9_.~-]{0,127}(/[A-Za-z0-9_.~-]{1,127}){0,7}$`)

// New checks the configuration and returns a client.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.ForceQuery {
		return nil, &Error{Code: CodeURL}
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return nil, &Error{Code: CodeURL}
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !pathPattern.MatchString(path) {
		return nil, &Error{Code: CodeURL}
	}
	if len(cfg.Key) < MinKeyBytes {
		return nil, fmt.Errorf("keyholder: the slot key must be at least %d bytes", MinKeyBytes)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	c := &Client{cfg: cfg, host: net.JoinHostPort(u.Hostname(), port), path: path, Now: time.Now}
	if net.ParseIP(u.Hostname()) == nil {
		c.name = u.Hostname()
	}
	d := &net.Dialer{Timeout: cfg.Timeout}
	c.Dial = d.DialContext
	return c, nil
}

var errPin = errors.New("certificate fingerprint mismatch")

// connect dials, makes the TLS handshake and checks the fingerprint inside
// it, so a wrong certificate never receives a byte of the request.
func (c *Client) connect(ctx context.Context) (*tls.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, c.cfg.Timeout)
	defer cancel()
	raw, err := c.Dial(ctx, "tcp", c.host)
	if err != nil {
		return nil, &Error{Code: CodeConnect}
	}
	pin := c.cfg.Fingerprint
	conf := &tls.Config{
		ServerName:   c.name,
		MinVersion:   tls.VersionTLS12,
		CipherSuites: ciphers.Modern(),
		// Keyholder's certificate is self-signed: no CA and no host name
		// are checked. VerifyConnection pins the exact certificate instead
		// and runs inside the handshake, before any request byte is sent.
		InsecureSkipVerify: true, //nolint:gosec // replaced by the fingerprint pin in VerifyConnection (SPEC §16.3)
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errPin
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin[:]) != 1 {
				return errPin
			}
			return nil
		},
	}
	conn := tls.Client(raw, conf)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close() //nolint:errcheck // the handshake error is the one to report
		if errors.Is(err, errPin) {
			return nil, &Error{Code: CodeFingerprint}
		}
		return nil, &Error{Code: CodeTLS}
	}
	return conn, nil
}

type request struct {
	ID    string `json:"id"`
	TS    int64  `json:"ts"`
	Nonce string `json:"nonce"`
	Sig   string `json:"sig"`
}

type response struct {
	CT string `json:"ct"`
	IV string `json:"iv"`
}

// Sign returns the request signature (exported for test vectors).
func Sign(key []byte, id string, ts int64, nonce, path string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "\n" + strconv.FormatInt(ts, 10) + "\n" + nonce + "\n" + path))
	return base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// Open decrypts a Keyholder answer (exported for test vectors).
func Open(key []byte, id string, ts int64, nonce string, body []byte) ([]byte, error) {
	var r response
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, &Error{Code: CodeResponse}
	}
	rawNonce, err1 := base64.StdEncoding.Strict().DecodeString(nonce)
	iv, err2 := base64.StdEncoding.Strict().DecodeString(r.IV)
	ct, err3 := base64.StdEncoding.Strict().DecodeString(r.CT)
	if err1 != nil || err2 != nil || err3 != nil || len(iv) != IVBytes || len(rawNonce) != NonceBytes {
		return nil, &Error{Code: CodeResponse}
	}
	k, err := hkdf.Key(sha256.New, key, rawNonce, responseInfo, 32)
	if err != nil {
		return nil, &Error{Code: CodeResponse}
	}
	defer clear(k)
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, &Error{Code: CodeResponse}
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, &Error{Code: CodeResponse}
	}
	out, err := aead.Open(nil, iv, ct, []byte(id+"\n"+strconv.FormatInt(ts, 10)+"\n"+nonce))
	if err != nil {
		return nil, &Error{Code: CodeResponse}
	}
	return out, nil
}

// Fetch asks Keyholder once for the slot secret. The secret is returned
// as Keyholder holds it (for the store: the base64 text of the half).
// When ctx ends during the exchange, Fetch returns the context error.
func (c *Client) Fetch(ctx context.Context) ([]byte, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close() //nolint:errcheck // one request per connection
	now := c.Now()
	_ = conn.SetDeadline(time.Now().Add(c.cfg.Timeout)) //nolint:errcheck // a failed deadline shows up as an I/O error
	rawNonce := make([]byte, NonceBytes)
	if _, err := rand.Read(rawNonce); err != nil {
		return nil, err
	}
	nonce := base64.StdEncoding.EncodeToString(rawNonce)
	ts := now.Unix()
	body, err := json.Marshal(request{ID: c.cfg.ID, TS: ts, Nonce: nonce, Sig: Sign(c.cfg.Key, c.cfg.ID, ts, nonce, c.path)})
	if err != nil {
		return nil, err
	}
	status, header, data, err := c.exchange(ctx, conn, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	serverTime, _ := http.ParseTime(header.Get("Date")) //nolint:errcheck // a missing or bad Date is a zero time
	if status != http.StatusOK {
		code := CodeRefused
		if !serverTime.IsZero() && absDuration(serverTime.Sub(now)) > MaxSkew {
			code = CodeClockSkew
		}
		return nil, &Error{Code: code, Sent: true, ServerTime: serverTime}
	}
	if len(data) > MaxResponseSize {
		return nil, &Error{Code: CodeResponse, Sent: true, ServerTime: serverTime}
	}
	secret, err := Open(c.cfg.Key, c.cfg.ID, ts, nonce, data)
	if err != nil {
		return nil, &Error{Code: CodeResponse, Sent: true, ServerTime: serverTime}
	}
	return secret, nil
}

// exchange writes one request and returns the status, the header and at
// most MaxResponseSize+1 bytes of the body of the answer. The body of an
// answer other than a release may be incomplete: once its status and
// header have arrived, such an answer is final (SPEC §16.3). When ctx
// ends first, the exchange ends at once with the context error.
func (c *Client) exchange(ctx context.Context, conn net.Conn, method string, body []byte) (int, http.Header, []byte, error) {
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now()) //nolint:errcheck // a closed connection has ended the exchange already
	})
	defer stop()
	req, err := http.NewRequest(method, "https://"+c.host+c.path, bytes.NewReader(body)) //nolint:noctx // the deadline is set on the connection
	if err != nil {
		return 0, nil, nil, &Error{Code: CodeURL}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Body, req.ContentLength = nil, 0
	}
	req.Close = true
	req.Header.Set("User-Agent", "aldap")
	if err := req.Write(conn); err != nil {
		return 0, nil, nil, lost(ctx)
	}
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(conn, 64<<10)), req)
	if err != nil {
		return 0, nil, nil, lost(ctx)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponseSize+1))
	_ = resp.Body.Close() //nolint:errcheck // read-only
	if err != nil && resp.StatusCode == http.StatusOK {
		return 0, nil, nil, lost(ctx)
	}
	return resp.StatusCode, resp.Header, data, nil
}

// lost is the error of an exchange that broke off after the request may
// have been sent: the context error when ctx ended it.
func lost(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("keyholder: %w", err)
	}
	return &Error{Code: CodeConnect, Sent: true}
}

// Probe makes the TLS handshake with the pin and sends a GET, which
// Keyholder refuses without counting a release; it returns how far the
// Keyholder clock is ahead of this one (SPEC §16.3: aldap check --online).
// When ctx ends during the exchange, Probe returns the context error.
func (c *Client) Probe(ctx context.Context) (time.Duration, error) {
	conn, err := c.connect(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Close()                                  //nolint:errcheck // one request per connection
	_ = conn.SetDeadline(time.Now().Add(c.cfg.Timeout)) //nolint:errcheck // a failed deadline shows up as an I/O error
	now := c.Now()
	_, header, _, err := c.exchange(ctx, conn, http.MethodGet, nil)
	if err != nil {
		return 0, err
	}
	serverTime, err := http.ParseTime(header.Get("Date"))
	if err != nil {
		return 0, &Error{Code: CodeResponse}
	}
	return serverTime.Sub(now.Truncate(time.Second)), nil
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

var hexKey = regexp.MustCompile(`^(?:[0-9A-Fa-f]{2})+$`)

// ParseKey reads a slot key the way Keyholder does: blanks removed, hex
// when it has only hex digits, otherwise base64 (standard or URL-safe,
// padding optional); at least MinKeyBytes bytes. The error never contains
// the key.
func ParseKey(text []byte) ([]byte, error) {
	v := strings.Join(strings.Fields(string(text)), "")
	var raw []byte
	var err error
	if hexKey.MatchString(v) {
		raw, err = hex.DecodeString(v)
	} else {
		v = strings.NewReplacer("-", "+", "_", "/").Replace(v)
		if r := len(v) % 4; r != 0 {
			v += strings.Repeat("=", 4-r)
		}
		raw, err = base64.StdEncoding.DecodeString(v)
	}
	if err != nil || len(raw) < MinKeyBytes {
		return nil, fmt.Errorf("keyholder: the slot key must be hex or base64 of at least %d bytes", MinKeyBytes)
	}
	return raw, nil
}

// Policy is the retry policy of Obtain (SPEC §16.3): a failure without an
// answer is retried with a growing pause; any answer but a release stops.
// A request that may have reached Keyholder counts against its daily
// limit, so such failures are retried at most MaxSentRetries times.
type Policy struct {
	FirstPause     time.Duration
	MaxPause       time.Duration
	MaxSentRetries int
	// Sleep waits d or until ctx ends (tests replace it).
	Sleep func(ctx context.Context, d time.Duration) error
	// OnRetry is called before each pause with the failure.
	OnRetry func(err *Error, pause time.Duration)
}

// DefaultPolicy pauses 5 s, doubling up to 5 min, two retries after a sent request.
func DefaultPolicy() Policy {
	return Policy{FirstPause: 5 * time.Second, MaxPause: 5 * time.Minute, MaxSentRetries: 2, Sleep: sleep}
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Obtain calls fetch until it succeeds, fails for good or ctx ends.
func Obtain(ctx context.Context, fetch func(context.Context) ([]byte, error), p Policy) ([]byte, error) {
	if p.Sleep == nil {
		p.Sleep = sleep
	}
	pause, sent := p.FirstPause, 0
	for {
		secret, err := fetch(ctx)
		if err == nil {
			return secret, nil
		}
		var ke *Error
		if !errors.As(err, &ke) || !ke.Transport() {
			return nil, err
		}
		if ke.Sent {
			if sent >= p.MaxSentRetries {
				return nil, err
			}
			sent++
		}
		if p.OnRetry != nil {
			p.OnRetry(ke, pause)
		}
		if err := p.Sleep(ctx, pause); err != nil {
			return nil, err
		}
		pause = min(pause*2, p.MaxPause)
	}
}
