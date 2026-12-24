package webapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/totp"
)

// browserKey is a key of a browser: the private half signs as Web Crypto
// does (r and s, 32 bytes each), text is the public half as the page
// sends it.
type browserKey struct {
	priv *ecdsa.PrivateKey
	text string
	id   string
}

func newBrowserKey(tb testing.TB) browserKey {
	tb.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		tb.Fatal(err)
	}
	return keyOf(k)
}

func keyOf(k *ecdsa.PrivateKey) browserKey {
	raw, err := k.PublicKey.Bytes()
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(raw)
	return browserKey{priv: k, text: base64.RawURLEncoding.EncodeToString(raw), id: base64.RawURLEncoding.EncodeToString(sum[:])}
}

// testKey is the key of the browser of the tests.
var testKey = func() browserKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return keyOf(k)
}()

// sign signs msg as Web Crypto ECDSA with SHA-256 does.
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

// withTestKey gives a console session the key of the browser of the
// tests and the address of its browser, as a sign-in does.
func withTestKey(s *session) *session {
	pub, keyID, err := parseSessionKey(testKey.text)
	if err != nil {
		panic(err)
	}
	s.pub, s.keyID, s.bound = pub, keyID, boundOf(netip.MustParseAddr(browserIP))
	return s
}

// signAll does what the script of every open console page does while the
// time passes: it signs a challenge at half of session_proof, so the
// sessions of the tests of other things never miss a signature. The
// cookie of the tests stays the one in force.
func (t *sessions) signAll(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, s := range t.m {
		if k == s.cur && s.guarded() {
			s.proved = now
		}
	}
}

// keyLogin signs the emergency administrator in from addr with the key k.
func (e *env) keyLogin(k browserKey, addr string) Login {
	e.t.Helper()
	e.clk.add(totp.Period)
	r := e.do(req{method: "POST", path: adminPrefix + "login", token: adminToken, addr: addr,
		body: LoginRequest{Kind: KindEmergency, Username: rescueUser, Password: rescuePass, Code: e.code(), Key: k.text}})
	if r.status != http.StatusOK {
		e.t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	var l Login
	if err := json.Unmarshal(r.body, &l); err != nil {
		e.t.Fatal(err)
	}
	return l
}

// sessionFrom asks for the session from the browser address addr.
func (e *env) sessionFrom(l Login, addr string) resp {
	e.t.Helper()
	return e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session, csrf: l.CSRF, addr: addr})
}

// challenge asks for a challenge for the session.
func (e *env) challenge(l Login, action, digest string) (Challenge, resp) {
	e.t.Helper()
	r := e.do(req{method: "POST", path: adminPrefix + "session/challenge", token: adminToken, session: l.Session, csrf: l.CSRF,
		body: ChallengeRequest{Action: action, Digest: digest}})
	var ch Challenge
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &ch); err != nil {
			e.t.Fatal(err)
		}
	}
	return ch, r
}

// proof sends a signature of a challenge.
func (e *env) proof(l Login, challenge, signature string) (Proof, resp) {
	e.t.Helper()
	r := e.do(req{method: "POST", path: adminPrefix + "session/proof", token: adminToken, session: l.Session, csrf: l.CSRF,
		body: ProofRequest{Challenge: challenge, Signature: signature}})
	var p Proof
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &p); err != nil {
			e.t.Fatal(err)
		}
	}
	return p, r
}

// extend signs a fresh challenge with k and returns the new cookie.
func (e *env) extend(l Login, k browserKey) Login {
	e.t.Helper()
	ch, r := e.challenge(l, "", "")
	if r.status != http.StatusOK {
		e.t.Fatalf("challenge: %d %s", r.status, r.body)
	}
	p, r := e.proof(l, ch.Challenge, k.sign(e.t, ProofMessage(ch.Challenge)))
	if r.status != http.StatusOK {
		e.t.Fatalf("proof: %d %s", r.status, r.body)
	}
	return Login{Session: p.Session, CSRF: l.CSRF}
}

// ended returns the web_session_ended events with the reason.
func (e *env) ended(reason string) []events.Event {
	var out []events.Event
	for _, ev := range e.ev.all() {
		if ev.Event == events.WebSessionEnded && ev.Reason == reason {
			out = append(out, ev)
		}
	}
	return out
}

// TestSessionKey_LoginNeedsKey: a console sign-in without a valid public
// key of the browser does not finish, whatever the password; the refusal
// is written and not counted as a failure (SPEC §33.7).
func TestSessionKey_LoginNeedsKey(t *testing.T) {
	e := newEnv(t)
	other := newBrowserKey(t)
	raw, err := base64.RawURLEncoding.DecodeString(other.text)
	if err != nil {
		t.Fatal(err)
	}
	notOnCurve := append([]byte(nil), raw...)
	notOnCurve[64] ^= 1
	compressed := append([]byte{2 + raw[64]&1}, raw[1:33]...)
	for name, key := range map[string]string{
		"none":         "-",
		"not base64":   "not a key!",
		"compressed":   base64.RawURLEncoding.EncodeToString(compressed),
		"not on curve": base64.RawURLEncoding.EncodeToString(notOnCurve),
		"too long":     other.text + "AAAA",
		"padded":       base64.URLEncoding.EncodeToString(raw),
	} {
		for i := 0; i < 2; i++ {
			e.clk.add(totp.Period)
			l := LoginRequest{Kind: KindEmergency, Username: rescueUser, Password: rescuePass, Code: e.code(), Key: key}
			q := req{method: "POST", path: adminPrefix + "login", token: adminToken, body: l}
			if key == "-" {
				q.body = nil
				q.raw = fmt.Sprintf(`{"kind":%q,"username":%q,"password":%q,"code":%q}`, KindEmergency, rescueUser, rescuePass, e.code())
			}
			r := e.do(q)
			if r.status != http.StatusBadRequest || r.code() != ReasonNoSessionKey || bytes.Contains(r.body, []byte(`"session"`)) {
				t.Errorf("%s: %d %s", name, r.status, r.body)
			}
		}
	}
	if n := e.ev.count(events.WebLoginFail, ReasonNoSessionKey); n != 12 {
		t.Errorf("%d web_login_fail with no_session_key, want 12", n)
	}
	if n := e.s.sessions.len(); n != 0 {
		t.Errorf("%d sessions after refused sign-ins", n)
	}
	// Twelve refusals locked nothing: the next sign-in with a key works.
	e.keyLogin(testKey, "")
}

// TestSessionKey_AddressChange: a call of a console session from another
// address ends it and its server permission; an IPv6 session keeps to its
// /64 network. The user page does not change (SPEC §33.7).
func TestSessionKey_AddressChange(t *testing.T) {
	for _, tc := range []struct {
		name, at, same, other string
	}{
		{"IPv4", "203.0.113.7", "203.0.113.7", "203.0.113.8"},
		{"IPv6", "2001:db8:1:2::5", "2001:db8:1:2:ffff::9", "2001:db8:1:3::5"},
		{"IPv4 in IPv6", "203.0.113.7", "::ffff:203.0.113.7", "::ffff:203.0.113.9"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			l := e.keyLogin(testKey, tc.at)
			if r := e.sessionFrom(l, tc.same); r.status != http.StatusOK {
				t.Fatalf("same network: %d %s", r.status, r.body)
			}
			if r := e.sessionFrom(l, tc.other); r.status != http.StatusUnauthorized || r.code() != "session_required" {
				t.Fatalf("other address: %d %s", r.status, r.body)
			}
			if r := e.sessionFrom(l, tc.at); r.status != http.StatusUnauthorized {
				t.Errorf("the session lives on after the other address: %d", r.status)
			}
			got := e.ended(EndAddressChanged)
			if len(got) != 1 || got[0].Level != events.LevelHigh || got[0].Account != rescueUser || got[0].Data["kind"] != KindEmergency || got[0].Data["app"] != AppAdmin {
				t.Fatalf("events: %+v", got)
			}
			if net := got[0].ClientIP; net == "" {
				t.Error("the event lacks the address of the call")
			}
		})
	}
	t.Run("user page", func(t *testing.T) {
		e, _ := pageEnv(t)
		l := e.signIn("uma", umaPass)
		r := e.do(req{method: "GET", path: portalPrefix + "session", token: portalToken, session: l.Session, csrf: l.CSRF, addr: "198.51.100.20"})
		if r.status != http.StatusOK || !e.alive(l) {
			t.Fatalf("user page from another address: %d %s", r.status, r.body)
		}
		if n := e.ev.count(events.WebSessionEnded, ""); n != 0 {
			t.Errorf("%d web_session_ended for the user page", n)
		}
	})
}

// TestSessionKey_ProofExpires: a session whose browser signs nothing for
// session_proof ends with an event of level low; signing at half of it
// keeps the session (SPEC §33.7).
func TestSessionKey_ProofExpires(t *testing.T) {
	e := newEnv(t)
	e.lazyBrowser = true
	l := e.keyLogin(testKey, "")
	if l.ProofIn != 150 {
		t.Errorf("proof_in after sign-in: %d, want 150", l.ProofIn)
	}
	// Before half of the window the core says to wait.
	e.clk.add(time.Minute)
	ch, r := e.challenge(l, "", "")
	if r.status != http.StatusOK || ch.ProofIn != 90 || ch.Key != testKey.id || !ch.Expires.Equal(e.clk.now().Add(time.Minute)) {
		t.Fatalf("early challenge: %d %+v", r.status, ch)
	}
	// Three signatures, each after four minutes: twelve minutes in all.
	for i := 0; i < 3; i++ {
		e.clk.add(4 * time.Minute)
		if r := e.sessionFrom(l, ""); r.status != http.StatusOK {
			t.Fatalf("round %d: %d %s", i, r.status, r.body)
		}
		l = e.extend(l, testKey)
	}
	e.clk.add(5*time.Minute + time.Second)
	if r := e.sessionFrom(l, ""); r.status != http.StatusUnauthorized {
		t.Fatalf("without a signature: %d %s", r.status, r.body)
	}
	got := e.ended(EndProofExpired)
	if len(got) != 1 || got[0].Level != events.LevelLow {
		t.Fatalf("events: %+v", got)
	}
}

// TestSessionKey_CookieReplaced: every signature replaces the cookie. The
// previous one stays in force until the browser uses the new one (an
// answer lost on the way), then works for 30 seconds without extending
// the session; a use after that ends the session (SPEC §33.7).
func TestSessionKey_CookieReplaced(t *testing.T) {
	e := newEnv(t)
	first := e.keyLogin(testKey, "")
	second := e.extend(first, testKey)
	if second.Session == first.Session {
		t.Fatal("the cookie was not replaced")
	}
	// The answer with the new cookie was lost: the old one still extends.
	e.clk.add(time.Minute)
	third := e.extend(first, testKey)
	if r := e.sessionFrom(second, ""); r.status != http.StatusUnauthorized {
		t.Errorf("a cookie replaced before its first use works: %d", r.status)
	}
	if n := e.ev.count(events.WebSessionEnded, ""); n != 0 {
		t.Fatalf("a lost answer ended the session: %v", e.ev.all())
	}
	// The browser uses the new cookie: the old one works for 30 s and
	// never extends.
	if r := e.sessionFrom(third, ""); r.status != http.StatusOK {
		t.Fatalf("new cookie: %d %s", r.status, r.body)
	}
	e.clk.add(20 * time.Second)
	if r := e.sessionFrom(first, ""); r.status != http.StatusOK {
		t.Fatalf("old cookie within 30 s: %d %s", r.status, r.body)
	}
	ch, r := e.challenge(third, "", "")
	if r.status != http.StatusOK {
		t.Fatal(r.status)
	}
	if _, r := e.proof(first, ch.Challenge, testKey.sign(t, ProofMessage(ch.Challenge))); r.status != http.StatusConflict || r.code() != "old_cookie" {
		t.Fatalf("proof with the old cookie: %d %s", r.status, r.body)
	}
	if r := e.sessionFrom(third, ""); r.status != http.StatusOK {
		t.Fatalf("the refused proof ended the session: %d", r.status)
	}
	e.clk.add(11 * time.Second)
	if r := e.sessionFrom(first, ""); r.status != http.StatusUnauthorized {
		t.Fatalf("old cookie after 30 s: %d %s", r.status, r.body)
	}
	if r := e.sessionFrom(third, ""); r.status != http.StatusUnauthorized {
		t.Errorf("the session lives on after the old cookie: %d", r.status)
	}
	got := e.ended(EndOldCookie)
	if len(got) != 1 || got[0].Level != events.LevelHigh || got[0].Account != rescueUser {
		t.Fatalf("events: %+v", got)
	}
}

// TestStage38b_FirstCookieKnown: the first cookie of a console session ends
// it however many times the cookie was replaced since.
func TestStage38b_FirstCookieKnown(t *testing.T) {
	e := newEnv(t)
	first := e.keyLogin(testKey, "")
	last := first
	for range 40 {
		last = e.extend(last, testKey)
		if r := e.sessionFrom(last, ""); r.status != http.StatusOK {
			t.Fatalf("new cookie: %d %s", r.status, r.body)
		}
		e.clk.add(time.Minute)
	}
	if r := e.sessionFrom(first, ""); r.status != http.StatusUnauthorized {
		t.Fatalf("the first cookie: %d %s", r.status, r.body)
	}
	if got := e.ended(EndOldCookie); len(got) != 1 || got[0].Level != events.LevelHigh {
		t.Fatalf("events: %+v", got)
	}
	if r := e.sessionFrom(last, ""); r.status != http.StatusUnauthorized {
		t.Errorf("the session lives on after the first cookie: %d", r.status)
	}
}

// TestSessionKey_WrongSignature: a signature of another key, of another
// message or no signature at all ends the session with an event of level
// high (SPEC §33.7).
func TestSessionKey_WrongSignature(t *testing.T) {
	other := newBrowserKey(t)
	for name, sign := range map[string]func(t *testing.T, ch string) string{
		"another key":         func(t *testing.T, ch string) string { t.Helper(); return other.sign(t, ProofMessage(ch)) },
		"another challenge":   func(t *testing.T, ch string) string { t.Helper(); return testKey.sign(t, ProofMessage(ch+"x")) },
		"message of action":   func(t *testing.T, ch string) string { t.Helper(); return testKey.sign(t, ActionMessage(ch, "", "")) },
		"bare challenge":      func(t *testing.T, ch string) string { t.Helper(); return testKey.sign(t, []byte(ch)) },
		"empty":               func(*testing.T, string) string { return "" },
		"not base64":          func(*testing.T, string) string { return "not a signature!" },
		"DER instead of r||s": func(t *testing.T, ch string) string { t.Helper(); return derSign(t, testKey, ProofMessage(ch)) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			l := e.keyLogin(testKey, "")
			ch, r := e.challenge(l, "", "")
			if r.status != http.StatusOK {
				t.Fatal(r.status)
			}
			if _, r := e.proof(l, ch.Challenge, sign(t, ch.Challenge)); r.status != http.StatusUnauthorized {
				t.Fatalf("proof: %d %s", r.status, r.body)
			}
			if r := e.sessionFrom(l, ""); r.status != http.StatusUnauthorized {
				t.Errorf("the session lives on: %d", r.status)
			}
			if got := e.ended(EndProofFailed); len(got) != 1 || got[0].Level != events.LevelHigh {
				t.Errorf("events: %+v", got)
			}
		})
	}
}

// derSign signs as Go and OpenSSL do (ASN.1 DER), not as Web Crypto.
func derSign(t *testing.T, k browserKey, msg []byte) string {
	t.Helper()
	h := sha256.Sum256(msg)
	der, err := ecdsa.SignASN1(rand.Reader, k.priv, h[:])
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(der)
}

// TestSessionKey_Challenges: a challenge is used once, for 60 seconds, by
// its own session; at most four are open. A refused challenge does not
// end the session.
func TestSessionKey_Challenges(t *testing.T) {
	e := newEnv(t)
	l := e.keyLogin(testKey, "")
	ch, _ := e.challenge(l, "", "")
	l2 := e.extend(l, testKey)
	if _, r := e.proof(l2, ch.Challenge, testKey.sign(t, ProofMessage(ch.Challenge))); r.status != http.StatusOK {
		t.Fatalf("an earlier open challenge: %d %s", r.status, r.body)
	}
	// Used once.
	l3 := e.extend(l2, testKey)
	if _, r := e.proof(l3, ch.Challenge, testKey.sign(t, ProofMessage(ch.Challenge))); r.status != http.StatusForbidden || r.code() != "challenge_invalid" {
		t.Errorf("used twice: %d %s", r.status, r.body)
	}
	// 60 seconds.
	old, _ := e.challenge(l3, "", "")
	e.clk.add(61 * time.Second)
	if _, r := e.proof(l3, old.Challenge, testKey.sign(t, ProofMessage(old.Challenge))); r.status != http.StatusForbidden {
		t.Errorf("expired: %d %s", r.status, r.body)
	}
	// Four open at most: the fifth pushes out the first.
	var open []Challenge
	for i := 0; i < 5; i++ {
		c, _ := e.challenge(l3, "", "")
		open = append(open, c)
	}
	if _, r := e.proof(l3, open[0].Challenge, testKey.sign(t, ProofMessage(open[0].Challenge))); r.status != http.StatusForbidden {
		t.Errorf("a fifth open challenge: %d %s", r.status, r.body)
	}
	// The challenge of another session.
	e2 := e.keyLogin(newBrowserKey(t), "")
	foreign, _ := e.challenge(e2, "", "")
	if _, r := e.proof(l3, foreign.Challenge, testKey.sign(t, ProofMessage(foreign.Challenge))); r.status != http.StatusForbidden {
		t.Errorf("challenge of another session: %d %s", r.status, r.body)
	}
	// A challenge for an action does not extend the session.
	act, _ := e.challenge(l3, "request", "d1")
	if _, r := e.proof(l3, act.Challenge, testKey.sign(t, ProofMessage(act.Challenge))); r.status != http.StatusForbidden {
		t.Errorf("challenge of an action: %d %s", r.status, r.body)
	}
	if r := e.sessionFrom(l3, ""); r.status != http.StatusOK {
		t.Fatalf("refused challenges ended the session: %d", r.status)
	}
	// Bounds of the request.
	for name, body := range map[string]ChallengeRequest{
		"action without digest": {Action: "request"},
		"digest without action": {Digest: "d"},
		"long action":           {Action: strings.Repeat("a", maxActionLen+1), Digest: "d"},
		"long digest":           {Action: "a", Digest: strings.Repeat("d", maxDigestLen+1)},
	} {
		r := e.do(req{method: "POST", path: adminPrefix + "session/challenge", token: adminToken, session: l3.Session, csrf: l3.CSRF, body: body})
		if r.status != http.StatusBadRequest {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	// No CSRF token.
	r := e.do(req{method: "POST", path: adminPrefix + "session/challenge", token: adminToken, session: l3.Session, body: ChallengeRequest{}})
	if r.status != http.StatusForbidden {
		t.Errorf("without the token of the session: %d", r.status)
	}
	if n := e.ev.count(events.WebSessionEnded, ""); n != 0 {
		t.Errorf("%d sessions ended", n)
	}
}

// TestSessionKey_QuietCalls: the calls of the script are not activity, so
// an open page never keeps an idle session (SPEC §33.7, session_idle).
func TestSessionKey_QuietCalls(t *testing.T) {
	e := newEnv(t)
	e.lazyBrowser = true
	l := e.keyLogin(testKey, "")
	for i := 0; i < 6; i++ {
		e.clk.add(2*time.Minute + 30*time.Second)
		l = e.extend(l, testKey)
		if i == 0 {
			if r := e.sessionFrom(l, ""); r.status != http.StatusOK {
				t.Fatalf("first call: %d", r.status)
			}
		}
	}
	// 12.5 minutes of signatures alone, then three more: session_idle
	// (15m) after the last ordinary call ended the session.
	e.clk.add(3 * time.Minute)
	if r := e.sessionFrom(l, ""); r.status != http.StatusUnauthorized {
		t.Fatalf("idle session: %d %s", r.status, r.body)
	}
	if _, r := e.challenge(l, "", ""); r.status != http.StatusUnauthorized {
		t.Errorf("challenge of an idle session: %d", r.status)
	}
}

// TestSessionKey_Action: an action is confirmed only by a signature over
// a challenge that names it and its digest; a signature of another key
// ends the session.
func TestSessionKey_Action(t *testing.T) {
	e := newEnv(t)
	l := e.keyLogin(testKey, "")
	callOf := func(l Login) *call {
		f := e.s.sessions.get(AppAdmin, l.Session, browserIP, e.clk.now(), true)
		if !f.ok {
			t.Fatal("no session")
		}
		return &call{app: AppAdmin, sess: &f.sess, sid: f.sid, ip: browserIP, st: e.s.state.Load()}
	}
	signed := func(action, digest string, k browserKey, msg func(ch string) []byte) ActionProof {
		ch, r := e.challenge(l, action, digest)
		if r.status != http.StatusOK {
			t.Fatalf("challenge: %d %s", r.status, r.body)
		}
		return ActionProof{Challenge: ch.Challenge, Signature: k.sign(t, msg(ch.Challenge))}
	}
	right := func(ch string) []byte { return ActionMessage(ch, "request", "d1") }
	p := signed("request", "d1", testKey, right)
	if err := e.s.checkAction(callOf(l), "request", "d1", p); err != nil {
		t.Fatalf("right signature: %v", err)
	}
	if err := e.s.checkAction(callOf(l), "request", "d1", p); !errors.Is(err, errActionProof) {
		t.Errorf("used twice: %v", err)
	}
	for name, tc := range map[string]struct {
		action, digest string
		p              ActionProof
	}{
		"other action":       {"apply", "d1", signed("request", "d1", testKey, right)},
		"other digest":       {"request", "d2", signed("request", "d1", testKey, right)},
		"challenge of proof": {"request", "d1", signed("", "", testKey, right)},
		"none":               {"request", "d1", ActionProof{}},
	} {
		if err := e.s.checkAction(callOf(l), tc.action, tc.digest, tc.p); !errors.Is(err, errActionProof) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if r := e.sessionFrom(l, ""); r.status != http.StatusOK {
		t.Fatalf("refused actions ended the session: %d", r.status)
	}
	for name, msg := range map[string]func(ch string) []byte{
		"message of proof": ProofMessage,
		"another key":      nil,
	} {
		k := testKey
		if msg == nil {
			k, msg = newBrowserKey(t), right
		}
		p := signed("request", "d1", k, msg)
		if err := e.s.checkAction(callOf(l), "request", "d1", p); !errors.Is(err, errSessionEnded) {
			t.Fatalf("%s: %v", name, err)
		}
		if r := e.sessionFrom(l, ""); r.status != http.StatusUnauthorized {
			t.Fatalf("%s: the session lives on: %d", name, r.status)
		}
		l = e.keyLogin(testKey, "")
	}
	if n := len(e.ended(EndProofFailed)); n != 2 {
		t.Errorf("%d web_session_ended proof_failed, want 2", n)
	}
}

// TestSessionKey_NoKeyNoSession: a console session that somehow has no key
// never acts.
func TestSessionKey_NoKeyNoSession(t *testing.T) {
	e := newEnv(t)
	id, csrf, err := e.s.sessions.create(&session{app: AppAdmin, kind: KindEmergency, account: rescueUser, role: config.RoleAdmin, ip: browserIP}, e.clk.now())
	if err != nil {
		t.Fatal(err)
	}
	if r := e.sessionFrom(Login{Session: id, CSRF: csrf}, ""); r.status != http.StatusUnauthorized {
		t.Fatalf("session without a key: %d %s", r.status, r.body)
	}
}
