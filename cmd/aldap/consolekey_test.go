package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/events/schematest"
	"aldap/internal/webapi"
)

// browserKey is the key the sign-in page of the console creates in the
// browser (SPEC §33.7): the private half signs as Web Crypto does, text is
// the public half as the page sends it.
type browserKey struct {
	priv *ecdsa.PrivateKey
	text string
	// id is the thumbprint of the public half.
	id string
}

// consoleKey is the key of the browser of the tests that sign in to the
// console; it is created for every run and never written down.
var consoleKey = makeBrowserKey()

// makeBrowserKey creates the key of another browser.
func makeBrowserKey() browserKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(raw)
	return browserKey{priv: k, text: base64.RawURLEncoding.EncodeToString(raw), id: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// sign signs msg as Web Crypto ECDSA with SHA-256 does: r and s, 32 bytes
// each, in base64url.
func (k browserKey) sign(tb testing.TB, msg []byte) string {
	tb.Helper()
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k.priv, h[:])
	if err != nil {
		tb.Fatal(err)
	}
	out := make([]byte, 64)
	r.FillBytes(out[:32])
	s.FillBytes(out[32:])
	return base64.RawURLEncoding.EncodeToString(out)
}

// proofStep is how long the page of a test stays open between two
// signatures: less than half of the default session_proof.
const proofStep = 2 * time.Minute

// pass moves the clock as time passes with console pages open: in steps
// of proofStep, the browser of each session signing a challenge after
// each (SPEC §33.7). The sessions get their new identifiers.
func (p *panelRun) pass(t *testing.T, d time.Duration, sessions ...*webapi.Login) {
	t.Helper()
	for d > 0 {
		step := min(d, proofStep)
		p.b.clk.add(step)
		d -= step
		for _, sess := range sessions {
			p.prove(t, sess)
		}
	}
}

// prove signs a challenge of the session with the key of the browser.
func (p *panelRun) prove(t *testing.T, sess *webapi.Login) {
	t.Helper()
	var ch webapi.Challenge
	status, raw := p.do(t, http.MethodPost, "session/challenge", *sess, webapi.ChallengeRequest{}, &ch)
	want(t, "challenge", status, raw, http.StatusOK, "")
	var pr webapi.Proof
	status, raw = p.do(t, http.MethodPost, "session/proof", *sess,
		webapi.ProofRequest{Challenge: ch.Challenge, Signature: consoleKey.sign(t, webapi.ProofMessage(ch.Challenge))}, &pr)
	want(t, "proof", status, raw, http.StatusOK, "")
	sess.Session = pr.Session
}

// pass moves the clock as time passes with the page open: in steps of
// proofStep, the script of the page signing a challenge after each.
func (p *ownPanel) pass(d time.Duration) {
	p.t.Helper()
	for d > 0 {
		step := min(d, proofStep)
		p.clk.add(step)
		d -= step
		p.prove()
	}
}

// prove does what the script of a console page does at half of
// session_proof: it signs a challenge of the core with the key of the
// browser, and the panel gives the browser the new cookie.
func (p *ownPanel) prove() {
	p.t.Helper()
	if status := p.proveWith(consoleKey); status != http.StatusOK {
		p.t.Fatalf("proof: %d\n%s", status, p.logs.String())
	}
}

// proveWith signs a challenge with the key k and returns the status of
// the proof.
func (p *ownPanel) proveWith(k browserKey) int {
	p.t.Helper()
	csrf := p.cookies["__Host-aldap-admin-csrf"]
	var ch scriptAnswer
	if status := p.script("/session/challenge", map[string]string{"csrf": csrf}, &ch); status != http.StatusOK {
		p.t.Fatalf("challenge: %d\n%s", status, p.logs.String())
	}
	return p.script("/session/proof", map[string]string{"csrf": csrf, "challenge": ch.Challenge,
		"signature": k.sign(p.t, webapi.ProofMessage(ch.Challenge))}, nil)
}

// scriptAnswer is the answer of the panel to the script of a page.
type scriptAnswer struct {
	Challenge string `json:"challenge"`
	ProofIn   int    `json:"proof_in"`
	Signin    string `json:"signin"`
}

// script sends a call of the script of a console page, reads its answer
// and returns its status.
func (p *ownPanel) script(target string, body, out any) int {
	p.t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		p.t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, tPanelOrigin+target, strings.NewReader(string(raw)))
	r.RemoteAddr = p.browser() + ":40000"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", tPanelOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	for name, value := range p.cookies {
		r.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	w := httptest.NewRecorder()
	p.srv.ServeHTTP(w, r)
	for _, ck := range w.Result().Cookies() {
		if ck.MaxAge < 0 {
			delete(p.cookies, ck.Name)
		} else {
			p.cookies[ck.Name] = ck.Value
		}
	}
	if out != nil {
		if err := json.Unmarshal(w.Body.Bytes(), out); err != nil {
			p.t.Fatalf("%s: %d %q: %v", target, w.Code, w.Body.String(), err)
		}
	}
	return w.Code
}

// TestStage34a_SessionOfTheConsole is TESTING 279–281 on a real core
// behind the panel: the sign-in needs the key of the browser, the
// signature of the page replaces the cookie, and a call from another
// address or a signature of another key ends the session with
// web_session_ended (SPEC §33.7).
func TestStage34a_SessionOfTheConsole(t *testing.T) {
	p := startOwnPanel(t)
	signIn := func(key []string) answer {
		p.do(http.MethodGet, "/sign-in?account=emergency", nil)
		return p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": key,
			"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}})
	}
	// Without the key, and with a key that is no P-256 point.
	for name, key := range map[string][]string{"no key": nil, "not a key": {"BGFub3RoZXIta2V5"}} {
		a := p.must(name, signIn(key), http.StatusBadRequest)
		if !strings.Contains(a.body, "This browser cannot sign in to the admin panel securely") || p.cookies["__Host-aldap-admin-session"] != "" {
			t.Fatalf("%s:\n%s", name, a.body)
		}
	}
	wantWebEvent(t, p.r, "web_login_fail", "no_session_key", "")

	// The signature replaces the cookie; the page keeps working.
	p.must("sign-in", signIn([]string{consoleKey.text}), http.StatusSeeOther)
	page := p.must("overview", p.do(http.MethodGet, "/", nil), http.StatusOK)
	if !strings.Contains(page.body, `data-proof="150"`) {
		t.Fatalf("the page lacks the time of the next signature:\n%s", page.body)
	}
	first := p.cookies["__Host-aldap-admin-session"]
	p.pass(12 * time.Minute)
	if p.cookies["__Host-aldap-admin-session"] == first {
		t.Fatal("the cookie was not replaced")
	}
	p.must("overview after the signatures", p.do(http.MethodGet, "/", nil), http.StatusOK)

	// Another address ends the session.
	p.from = "198.51.100.23"
	if a := p.do(http.MethodGet, "/", nil); a.status != http.StatusSeeOther || !strings.HasPrefix(a.location, "/sign-in") {
		t.Fatalf("from another address: %d %s", a.status, a.location)
	}
	p.from = ""
	if a := p.do(http.MethodGet, "/", nil); a.status != http.StatusSeeOther {
		t.Fatalf("the session lives on after another address: %d", a.status)
	}
	wantWebEvent(t, p.r, "web_session_ended", "address_changed", "high")

	// A signature of another key ends the session.
	p.must("sign-in", signIn([]string{consoleKey.text}), http.StatusSeeOther)
	other := func() browserKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return browserKey{priv: k}
	}()
	if status := p.proveWith(other); status != http.StatusUnauthorized || p.cookies["__Host-aldap-admin-session"] != "" {
		t.Fatalf("signature of another key: %d", status)
	}
	wantWebEvent(t, p.r, "web_session_ended", "proof_failed", "high")
}

// wantWebEvent waits for an event of the web API with the reason (and the
// level, when given) in the log of the daemon; the event is valid by the
// schema and names the emergency administrator.
func wantWebEvent(t *testing.T, r *running, kind, reason, level string) {
	t.Helper()
	sch, err := schematest.Load()
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, kind+" "+reason+" event", func() bool {
		for _, line := range strings.Split(r.logs.String(), "\n") {
			if !strings.Contains(line, `"schema":"aldap.event.v1"`) || !strings.Contains(line, `"event":"`+kind+`"`) {
				continue
			}
			var doc map[string]any
			if json.Unmarshal([]byte(line), &doc) != nil || doc["reason"] != reason || (level != "" && doc["level"] != level) {
				continue
			}
			var v any
			_ = json.Unmarshal([]byte(line), &v)
			if errs := sch.Validate(v); len(errs) > 0 {
				t.Errorf("event violates the schema: %v\n%s", errs, line)
			}
			if doc["account"] != tRescueUser {
				t.Errorf("event of another account: %s", line)
			}
			return true
		}
		return false
	})
}
