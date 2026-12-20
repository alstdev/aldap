//go:build browser

package admin

// This file: the key of the console session in a real browser (SPEC
// §33.7, TESTING 280, 283), driven by webtest.Browser against a fake
// core that checks the key as the core does. Run it with `make browser`.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/webtest"
)

// consoleSite serves the console of the fake core over TLS at
// https://admin.example.org:<port>.
func consoleSite(t *testing.T) (e *env, base, spki string) {
	t.Helper()
	e = newEnv(t)
	ln, port := webtest.Listen(t)
	cfg := testConfig()
	cfg.AllowedHosts, cfg.BaseURL = []string{testHost + ":" + port}, testOrigin+":"+port
	srv, err := web.NewServer(web.Options{Config: cfg, App: e.h, Fail: e.h.Fail, BodyLimits: BodyLimits, CSP: web.ConsoleContentSecurityPolicy})
	if err != nil {
		t.Fatal(err)
	}
	return e, cfg.BaseURL, webtest.ServeTLS(t, ln, testHost, srv.Handler())
}

// jsString is s as a string of a script.
func jsString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// shows reports whether the page shows the text.
func shows(t *testing.T, b *webtest.Browser, text string) bool {
	t.Helper()
	return b.Eval(`String(document.body.innerText.indexOf(`+jsString(t, text)+`) >= 0)`) == "true"
}

// fillSignIn types the name, the password and the code.
func fillSignIn(b *webtest.Browser) {
	b.Fill("username", testUser)
	b.Fill("password", testPassword)
	b.Fill("otp", testCode)
}

// storedKeys describes the keys the page keeps in IndexedDB: their number
// and, of the first, the type, whether it can be exported, the algorithm
// and its thumbprint.
const storedKeys = `new Promise(function (resolve, reject) {
  var open = indexedDB.open('aldap-console');
  open.onerror = reject;
  open.onsuccess = function () {
    if (!open.result.objectStoreNames.contains('keys')) { resolve('0'); return; }
    var all = open.result.transaction('keys').objectStore('keys').getAll();
    all.onerror = reject;
    all.onsuccess = function () {
      var k = all.result;
      if (k.length === 0) { resolve('0'); return; }
      resolve([k.length, k[0].key.type, k[0].key.extractable, k[0].key.algorithm.name, k[0].key.algorithm.namedCurve, k[0].id].join(' '));
    };
  };
})`

// exportKey tries to take the private key out of the browser.
const exportKey = `new Promise(function (resolve) {
  var open = indexedDB.open('aldap-console');
  open.onsuccess = function () {
    var all = open.result.transaction('keys').objectStore('keys').getAll();
    all.onsuccess = function () {
      crypto.subtle.exportKey('pkcs8', all.result[0].key).then(function () { resolve('exported'); }, function () { resolve('refused'); });
    };
  };
})`

// waitProofs waits until the fake core took n signatures.
func waitProofs(t *testing.T, e *env, n int) {
	t.Helper()
	deadline := time.Now().Add(webtest.BrowserTimeout)
	for e.core.proofs() < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d signatures, want %d", e.core.proofs(), n)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestBrowser_ConsoleSessionKey: the sign-in creates a key that cannot be
// exported, keeps it in IndexedDB and sends its public half; the pages
// sign the challenges of the core with it, which replaces the cookie; a
// refused signature leads to the sign-in page (TESTING 280).
func TestBrowser_ConsoleSessionKey(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(1)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	if b.Eval(`String(document.querySelector('[data-key-error]').hidden)`) != "true" || shows(t, b, e.text("signin.noscript")) || shows(t, b, e.text("signin.key_failed")) {
		t.Fatal("the sign-in page shows an explanation while the script works")
	}
	fillSignIn(b)
	b.Submit("otp")
	if got := b.Eval(`location.pathname`); got != pathHome {
		t.Fatalf("after the sign-in: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	e.core.mu.Lock()
	id := e.core.keys.id
	e.core.mu.Unlock()
	if got, want := b.Eval(storedKeys), "1 private false ECDSA P-256 "+id; got != want {
		t.Fatalf("the key in the browser: %q, want %q", got, want)
	}
	if got := b.Eval(exportKey); got != "refused" {
		t.Errorf("the private key: %s", got)
	}

	// The page signs; each signature gives a new cookie, and the page
	// keeps working with it.
	waitProofs(t, e, 3)
	b.Open(base + pathHome)
	if got := b.Eval(`location.pathname`); got != pathHome {
		t.Fatalf("after the signatures: %s", got)
	}
	waitProofs(t, e, 4)

	// Signing in again creates a new key; the old one stays until the
	// longest session ends.
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[action="/sign-out"] button').click();return ''})()`)
	})
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	if got := b.Eval(storedKeys); !strings.HasPrefix(got, "2 ") {
		t.Errorf("keys after a second sign-in: %q", got)
	}

	// A signature the core refuses ends the session: the page goes to
	// the sign-in page.
	b.Loaded(func() { e.core.set(func(f *fakeCore) { f.keys.refuse = true }) })
	if got := b.Eval(`location.pathname + location.search`); got != pathSignIn+"?notice=ended" {
		t.Fatalf("after a refused signature: %s", got)
	}
}

// TestBrowser_ConsoleCookieElsewhere: the cookie carried to another
// profile opens a page but cannot extend the session there: that profile
// has no key (TESTING 280).
func TestBrowser_ConsoleCookieElsewhere(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	cookies := b.Cookies()
	b.Open("about:blank")
	e.core.set(func(f *fakeCore) { f.keys.proofIn = 1 })
	before := e.core.called("challenge")

	o := b.Other()
	o.SetCookies(base, cookies)
	o.Open(base + pathHome)
	if got := o.Eval(`location.pathname`); got != pathHome {
		t.Fatalf("the carried cookie: %s", got)
	}
	deadline := time.Now().Add(webtest.BrowserTimeout)
	for e.core.called("challenge") == before {
		if time.Now().After(deadline) {
			t.Fatal("the other profile asked for no challenge")
		}
		time.Sleep(100 * time.Millisecond)
	}
	time.Sleep(2 * time.Second)
	if n := e.core.proofs(); n != 0 {
		t.Errorf("the other profile signed %d challenges", n)
	}
	if got := o.Eval(storedKeys); got != "0" {
		t.Errorf("keys in the other profile: %q", got)
	}
}

// TestBrowser_ConsoleWithoutScripts: without JavaScript the sign-in page
// of the console says it needs it, and the form does not sign in
// (TESTING 283).
func TestBrowser_ConsoleWithoutScripts(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Scripts(false)
	b.Open(base + pathSignIn)
	if !shows(t, b, e.text("signin.noscript")) || shows(t, b, e.text("signin.key_failed")) {
		t.Fatalf("without scripts:\n%s", b.Eval(`document.body.innerText`))
	}
	fillSignIn(b)
	b.Submit("otp")
	if got := b.Eval(`location.pathname`); got != pathSignIn || !shows(t, b, e.text("signin.key_failed")) {
		t.Fatalf("the form without scripts: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	if n := e.core.called("login"); n != 0 {
		t.Errorf("%d sign-ins reached the core", n)
	}
	if b.Cookies() != nil {
		for _, c := range b.Cookies() {
			if c.Name == cookieSession {
				t.Error("a session cookie was set")
			}
		}
	}
}

// TestBrowser_ConsoleNoKeyStorage: a browser that cannot keep the key
// gets the explanation and sends nothing (SPEC §33.7).
func TestBrowser_ConsoleNoKeyStorage(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Call(b.Session(), "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": "Object.defineProperty(window, 'indexedDB', {value: undefined});"}, nil)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Eval(`(function(){document.querySelector('[name="otp"]').form.querySelector('button[type="submit"]').click();return ''})()`)
	b.Wait("the explanation", `!document.querySelector('[data-key-error]').hidden`)
	if got := b.Eval(`location.pathname`); got != pathSignIn {
		t.Errorf("address: %s", got)
	}
	if n := e.core.called("login"); n != 0 {
		t.Errorf("%d sign-ins reached the core", n)
	}
	if got := b.Field("password"); got != testPassword {
		t.Errorf("the typed password was lost: %q", got)
	}
}

// TestBrowser_ConsolePermitRequest: the form of a request for the
// permission of the server is signed with the key of the session over a
// challenge that names the request; the core takes the signature and the
// page shows the code. Without scripts the form goes unsigned and the
// page says why (SPEC §33.4, §33.7; TESTING 282).
func TestBrowser_ConsolePermitRequest(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	b.Open(base + pathConfig)
	if !shows(t, b, e.text("permit.need.ask")) {
		t.Fatalf("no request form:\n%s", b.Eval(`document.body.innerText`))
	}
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[data-sign] button[type="submit"]').click();return ''})()`)
	})
	if got := b.Eval(`location.pathname + location.search`); got != pathConfig {
		t.Fatalf("after the request: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	if !shows(t, b, "ABCD-2345") || !shows(t, b, "aldapctl request approve "+testRequestCode) {
		t.Fatalf("the page does not show the code:\n%s", b.Eval(`document.body.innerText`))
	}
	if n := e.core.called("challenge request session"); n != 1 {
		t.Errorf("%d challenges of the request", n)
	}

	// Without scripts nothing signs the form: the core refuses it and the
	// page says why.
	e.core.set(func(f *fakeCore) { f.permit = fakePermit{} })
	b.Scripts(false)
	b.Open(base + pathConfig)
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[data-sign] button[type="submit"]').click();return ''})()`)
	})
	if got := b.Eval(`location.pathname + location.search`); got != pathConfig+"?permit=unsigned" || !shows(t, b, e.text("permit.error.unsigned")) {
		t.Fatalf("an unsigned request: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
}
