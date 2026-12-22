//go:build browser

package portal

// This file: the key of the browser on the user page and the cookie that
// every page replaces, in a real browser (SPEC §36.6, TESTING 358, 359).

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// realKeys makes the fake core check the signatures of the forms with the
// key of the sign-in, as the core does.
func (e *env) realKeys() {
	e.core.browserSigns = func(p core.ActionProof) error {
		e.core.signs = append(e.core.signs, p)
		if p.Signature == "" {
			return coreError(http.StatusForbidden, "action_unsigned")
		}
		raw, err := base64.RawURLEncoding.DecodeString(e.core.key)
		if err != nil {
			return core.ErrSession
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		sig, sigErr := base64.RawURLEncoding.DecodeString(p.Signature)
		h := sha256.Sum256([]byte("aldap page action\n" + p.Challenge + "\n" + core.SignAppPassword + "\nchat"))
		if err != nil || sigErr != nil || len(sig) != 64 || !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return core.ErrSession
		}
		return nil
	}
}

// pageKeys describes the keys the page keeps in IndexedDB: their number
// and, of the first, the type, whether it can be exported and the
// thumbprint.
const pageKeys = `new Promise(function (resolve, reject) {
  var open = indexedDB.open('aldap-page');
  open.onerror = reject;
  open.onsuccess = function () {
    if (!open.result.objectStoreNames.contains('keys')) { resolve('0'); return; }
    var all = open.result.transaction('keys').objectStore('keys').getAll();
    all.onerror = reject;
    all.onsuccess = function () {
      var k = all.result;
      resolve(k.length === 0 ? '0' : [k.length, k[0].key.type, k[0].key.extractable, k[0].id].join(' '));
    };
  };
})`

const pressSubmit = `(function(){document.querySelector('form[data-page-sign] button[type="submit"]').click();return ''})()`

func signInPageOf(b *webtest.Browser, base string) {
	b.Open(base + pathSignIn)
	b.Fill("username", testUser)
	b.Fill("password", testPassword)
	b.Submit("password")
	b.Fill("otp", testCode)
	b.Submit("otp")
}

// signedInSite is a user page whose person has 2FA and applications.
func signedInSite(t *testing.T) (e *env, base, spki string) {
	t.Helper()
	e, base, _, spki = browserSite(t)
	withApps(e)
	e.core.account.TOTP = true
	e.realKeys()
	return e, base, spki
}

// TestBrowser_PageKey: the sign-in creates a key that cannot be exported;
// the form of a password for an application is signed with it, once, and
// every page replaces the cookie.
func TestBrowser_PageKey(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	signInPageOf(b, base)
	if got := b.Eval(`location.pathname`); got != pathHome {
		t.Fatalf("after the sign-in: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	var id string
	e.core.set(func(f *fakeCore) { id = f.keyID() })
	if got, want := b.Eval(pageKeys), "1 private false "+id; id == testKeyID || got != want {
		t.Fatalf("the key in the browser: %q, want %q", got, want)
	}
	cookie := func() string {
		for _, c := range b.Cookies() {
			if c.Name == cookieSession {
				return c.Value
			}
		}
		return ""
	}
	before := cookie()
	b.Open(base + pathAppPasswordNew + "?profile=chat")
	if after := cookie(); after == "" || after == before {
		t.Errorf("the page did not replace the cookie: %q", after)
	}
	if text := b.Eval(`document.body.innerText`); strings.Contains(text, e.text("portal.sign.unsigned")) || strings.Contains(text, e.text("portal.sign.failed")) {
		t.Fatalf("the page shows an explanation while the script works:\n%s", text)
	}
	b.Fill("current", testPassword)
	b.Fill("otp", testCode)
	// Pressed twice in a row: one request.
	b.Loaded(func() {
		b.Eval(`(function(){var x=document.querySelector('form[data-page-sign] button[type="submit"]');x.click();x.click();return ''})()`)
	})
	if got := b.Eval(`document.body.innerText`); !strings.Contains(got, testAppPassword) {
		t.Fatalf("no password for the application:\n%s", got)
	}
	if n := e.core.called("app-generate chat"); n != 1 {
		t.Errorf("%d passwords made, want 1", n)
	}
	// Back in the history and once more: a page signs again.
	b.Open(base + pathAppPasswordNew + "?profile=chat")
	b.Fill("current", testPassword)
	b.Fill("otp", testCode)
	b.Submit("otp")
	if n := e.core.called("app-generate chat"); n != 2 {
		t.Errorf("%d passwords made, want 2", n)
	}

	// The cookie carried to another browser opens the page, but that
	// browser has no key: it sends nothing and says what to do.
	o := b.Other()
	o.SetCookies(base, b.Cookies())
	o.Open(base + pathAppPasswordNew + "?profile=chat")
	o.Fill("current", testPassword)
	o.Fill("otp", testCode)
	signs := 0
	e.core.set(func(f *fakeCore) { signs = len(f.signs) })
	o.Eval(pressSubmit)
	o.Wait("the explanation", `!document.querySelector('[data-sign-error]').hidden`)
	if got := o.Eval(`document.querySelector('[data-sign-error]').innerText`); !strings.Contains(got, e.text("portal.sign.failed")) || !strings.Contains(got, e.text("portal.sign.again")) {
		t.Errorf("the explanation: %q", got)
	}
	e.core.set(func(f *fakeCore) {
		if len(f.signs) != signs {
			t.Error("the form went without a signature")
		}
	})
	if got := o.Field("current"); got != testPassword {
		t.Errorf("the typed password was lost: %q", got)
	}
}

// TestBrowser_PageWithoutScripts: without JavaScript the person signs in
// and uses the page; only a password for an application says it needs it
// (SPEC §36.6).
func TestBrowser_PageWithoutScripts(t *testing.T) {
	e, base, spki := signedInSite(t)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Scripts(false)
	signInPageOf(b, base)
	if got := b.Eval(`location.pathname`); got != pathHome {
		t.Fatalf("after the sign-in: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	e.core.set(func(f *fakeCore) {
		if f.key != "" {
			t.Errorf("a key without scripts: %q", f.key)
		}
	})
	b.Open(base + pathChange)
	if got := b.Eval(`location.pathname`); got != pathChange {
		t.Errorf("another page: %s", got)
	}
	b.Open(base + pathAppPasswordNew + "?profile=chat")
	if got := b.Eval(`document.body.innerText`); !strings.Contains(got, e.text("portal.sign.unsigned")) {
		t.Errorf("no explanation:\n%s", got)
	}
	b.Fill("current", testPassword)
	b.Fill("otp", testCode)
	b.Submit("otp")
	if got := b.Eval(`document.body.innerText`); !strings.Contains(got, e.text("portal.sign.unsigned")) || strings.Contains(got, testAppPassword) {
		t.Errorf("the unsigned form:\n%s", got)
	}
}

// TestBrowser_PageNoKeyStorage: a browser that cannot keep a key signs in
// all the same.
func TestBrowser_PageNoKeyStorage(t *testing.T) {
	for name, source := range map[string]string{
		"no store":           `Object.defineProperty(window, 'indexedDB', {value: undefined});`,
		"no answer":          `Object.defineProperty(window, 'indexedDB', {value: {open: function () { return {}; }}});`,
		"the store is fault": `Object.defineProperty(window, 'indexedDB', {value: {open: function () { throw new Error('refused'); }}});`,
	} {
		t.Run(name, func(t *testing.T) {
			e, base, spki := signedInSite(t)
			b := webtest.StartBrowser(t, testHost, spki)
			b.Call(b.Session(), "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": source}, nil)
			signInPageOf(b, base)
			if got := b.Eval(`location.pathname`); got != pathHome {
				t.Fatalf("after the sign-in: %s\n%s", got, b.Eval(`document.body.innerText`))
			}
			e.core.set(func(f *fakeCore) {
				if f.key != "" {
					t.Errorf("a key that was not kept: %q", f.key)
				}
			})
		})
	}
}
