// Package khtest is a Keyholder stand-in for tests: one slot served over
// TLS with a self-signed certificate, the request checks and the sealed
// answer of the Keyholder protocol, and switches for refusals, lost
// connections and clock differences.
package khtest

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Mode selects how the stand-in answers.
type Mode int

const (
	// Release answers valid requests with the secret.
	Release Mode = iota
	// Refuse answers every request with 404, as Keyholder does for any
	// refusal (unknown id, limit reached, ...).
	Refuse
	// Drop reads the request and closes the connection without an answer.
	Drop
)

// Path is the request path of the stand-in.
const Path = "/k"

// Server is a running stand-in.
type Server struct {
	srv *httptest.Server
	id  string
	key []byte

	mu     sync.Mutex
	secret []byte
	mode   Mode
	skew   time.Duration
	seen   map[string]bool

	requests atomic.Int64
	releases atomic.Int64
}

// Start serves one slot until the test ends.
func Start(tb testing.TB, id string, key, secret []byte) *Server {
	tb.Helper()
	s := &Server{id: id, key: key, secret: secret, seen: map[string]bool{}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	tb.Cleanup(s.srv.Close)
	return s
}

// URL is https://127.0.0.1:<port>/k.
func (s *Server) URL() string { return s.srv.URL + Path }

// Fingerprint is the SHA-256 of the server certificate.
func (s *Server) Fingerprint() [32]byte { return sha256.Sum256(s.srv.Certificate().Raw) }

// FingerprintHex is Fingerprint as 64 hex digits.
func (s *Server) FingerprintHex() string { f := s.Fingerprint(); return hex.EncodeToString(f[:]) }

// SetMode switches how the next requests are answered.
func (s *Server) SetMode(m Mode) { s.mu.Lock(); s.mode = m; s.mu.Unlock() }

// SetSecret replaces the released secret.
func (s *Server) SetSecret(b []byte) { s.mu.Lock(); s.secret = b; s.mu.Unlock() }

// SetSkew moves the stand-in's clock (checks and Date header).
func (s *Server) SetSkew(d time.Duration) { s.mu.Lock(); s.skew = d; s.mu.Unlock() }

// Requests counts HTTP requests that reached the stand-in.
func (s *Server) Requests() int { return int(s.requests.Load()) }

// Releases counts released secrets.
func (s *Server) Releases() int { return int(s.releases.Load()) }

// Close stops the stand-in.
func (s *Server) Close() { s.srv.Close() }

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	s.mu.Lock()
	mode, skew, secret := s.mode, s.skew, s.secret
	s.mu.Unlock()
	now := time.Now().Add(skew)
	w.Header().Set("Date", now.UTC().Format(http.TimeFormat))
	body, err := io.ReadAll(io.LimitReader(r.Body, 1025))
	if mode == Drop {
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close() //nolint:errcheck // the point is to drop it
				return
			}
		}
	}
	out, ok := s.decide(r, body, err, now, mode, secret)
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out) //nolint:errcheck // test server
}

func (s *Server) decide(r *http.Request, body []byte, readErr error, now time.Time, mode Mode, secret []byte) ([]byte, bool) {
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")) //nolint:errcheck // an empty type is refused below
	if mode == Refuse || readErr != nil || len(body) > 1024 || r.Method != http.MethodPost || r.URL.Path != Path || ct != "application/json" {
		return nil, false
	}
	var req struct {
		ID    string `json:"id"`
		TS    int64  `json:"ts"`
		Nonce string `json:"nonce"`
		Sig   string `json:"sig"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || req.ID != s.id {
		return nil, false
	}
	if d := now.Unix() - req.TS; d > 60 || d < -60 {
		return nil, false
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(req.Nonce)
	if err != nil || len(raw) != 16 {
		return nil, false
	}
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte(req.ID + "\n" + strconv.FormatInt(req.TS, 10) + "\n" + req.Nonce + "\n" + Path))
	sig, err := base64.StdEncoding.DecodeString(req.Sig)
	if err != nil || !hmac.Equal(sig, m.Sum(nil)) {
		return nil, false
	}
	s.mu.Lock()
	replay := s.seen[req.Nonce]
	s.seen[req.Nonce] = true
	s.mu.Unlock()
	if replay {
		return nil, false
	}
	k, err := hkdf.Key(sha256.New, s.key, raw, "kh-resp-v1", 32)
	if err != nil {
		return nil, false
	}
	block, _ := aes.NewCipher(k)    //nolint:errcheck // 32-byte key
	aead, _ := cipher.NewGCM(block) //nolint:errcheck // standard nonce size
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return nil, false
	}
	ct2 := aead.Seal(nil, iv, secret, []byte(req.ID+"\n"+strconv.FormatInt(req.TS, 10)+"\n"+req.Nonce))
	out, _ := json.Marshal(map[string]string{"ct": base64.StdEncoding.EncodeToString(ct2), "iv": base64.StdEncoding.EncodeToString(iv)}) //nolint:errcheck // strings only
	s.releases.Add(1)
	return out, true
}
