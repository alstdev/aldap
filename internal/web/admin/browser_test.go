//go:build browser

package admin

// This file: the key of the console session, the draft and the export
// of sign-ins in a real browser (SPEC §33.6, §33.7, §33.10, §38.5; TESTING
// 271, 280, 283, 343, 357), driven by webtest.Browser against a fake
// core that checks the key as the core does. Run it with `make browser`.

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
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

// draftValue is the value of key in the draft of the fake core.
func draftValue(e *env, key string) string {
	e.core.mu.Lock()
	defer e.core.mu.Unlock()
	return e.core.drafts.values[key]
}

// TestBrowser_ConsoleDraft: the page of a key keeps what is typed in the
// draft while the administrator types; "Save" after the permission of
// the server ended keeps the draft and every field, and the request
// asked from there returns to the page with its code (SPEC §33.6;
// TESTING 271).
func TestBrowser_ConsoleDraft(t *testing.T) {
	const key = "ratelimit.ip.window"
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	e.core.set(func(f *fakeCore) {
		f.drafts.keys = sampleDraftKeys()
		f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig()}
	})
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	b.Open(base + editHref(key))
	if got := b.Field("value"); got != "1m" {
		t.Fatalf("the field: %q\n%s", got, b.Eval(`document.body.innerText`))
	}
	saved := `document.querySelector('[data-autosave-status]').textContent === ` + jsString(t, e.text("draft.edit.autosaved"))
	b.Fill("value", "2m")
	b.Wait("the autosave", saved)
	if got := draftValue(e, key); got != `"2m"` {
		t.Fatalf("the draft after the autosave: %q", got)
	}

	// The permission ends; the button keeps the draft and the field, and
	// the page offers the request.
	e.core.set(func(f *fakeCore) { f.permit = fakePermit{config: samplePermitConfig()} })
	b.Fill("value", "3m")
	b.Submit("value")
	if got := b.Eval(`location.pathname`); got != pathDraftSave {
		t.Fatalf("after the button: %s", got)
	}
	if got := b.Field("value"); got != "3m" || !shows(t, b, e.text("draft.edit.saved_permit")) || !shows(t, b, e.text("permit.need.ask")) {
		t.Fatalf("the page after the button: %q\n%s", got, b.Eval(`document.body.innerText`))
	}
	if got := draftValue(e, key); got != `"3m"` {
		t.Fatalf("the draft after the button: %q", got)
	}
	b.Fill("value", "4m")
	b.Wait("the autosave without the permission", saved)
	if got := draftValue(e, key); got != `"4m"` {
		t.Fatalf("the draft after the autosave without the permission: %q", got)
	}

	// The request returns to the page of the key and shows its code.
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[data-sign] button[type="submit"]').click();return ''})()`)
	})
	if got := b.Eval(`location.pathname + location.search`); got != editHref(key) || !shows(t, b, "ABCD-2345") {
		t.Fatalf("after the request: %s\n%s", got, b.Eval(`document.body.innerText`))
	}

	// With the permission the page shows the value of the draft.
	e.core.set(func(f *fakeCore) {
		f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig()}
	})
	b.Open(base + editHref(key))
	if got := b.Field("value"); got != "4m" {
		t.Fatalf("the field with the permission: %q\n%s", got, b.Eval(`document.body.innerText`))
	}

	// A critical key: the draft is asked for on the server, signed by the
	// browser over its digest (SPEC §33.5; TESTING 282).
	e.core.set(func(f *fakeCore) {
		f.drafts.values["api.enabled"] = "false"
		f.drafts.version++
	})
	b.Open(base + pathDraft)
	if strings.Contains(b.Eval(`document.body.innerHTML`), pathDraftApply) {
		t.Fatal("the page offers to apply a critical change in the admin panel")
	}
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[data-sign="change"] button[type="submit"]').click();return ''})()`)
	})
	if got := b.Eval(`location.pathname + location.search`); got != pathDraft || !shows(t, b, "WXYZ-6789") || !shows(t, b, "aldapctl request approve "+testChangeCode) {
		t.Fatalf("after the request to apply: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	var asked *core.ChangeRequest
	e.core.set(func(f *fakeCore) { asked = f.drafts.change })
	if asked == nil || asked.State != core.ChangePending {
		t.Fatalf("the request to apply: %+v", asked)
	}
}

// TestBrowser_ConsoleSigninExport: the form of the export of sign-ins
// goes from a real browser past the checks of the origin and the form: a
// refused code shows the error on the page, an accepted one downloads the
// file and the page stays (SPEC §38.5; TESTING 357).
func TestBrowser_ConsoleSigninExport(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	page := pathEvents + "?show=" + showSignins + "&account=dan"
	b.Open(base + page)
	b.Fill("code", "000000")
	b.Submit("code")
	if got := b.Eval(`location.pathname`); got != pathEventsExport || !shows(t, b, e.text("dir.code.refused")) {
		t.Fatalf("a refused code: %s\n%s", got, b.Eval(`document.body.innerText`))
	}

	exports := func() []core.SigninQuery {
		e.core.mu.Lock()
		defer e.core.mu.Unlock()
		return slices.Clone(e.core.signinExports)
	}
	b.Open(base + page)
	b.Fill("code", testCode)
	b.Eval(`(function(){document.querySelector('[name="code"]').form.querySelector('button[type="submit"]').click();return ''})()`)
	deadline := time.Now().Add(webtest.BrowserTimeout)
	for len(exports()) == 0 {
		if time.Now().After(deadline) {
			t.Fatalf("the export did not reach the core:\n%s", b.Eval(`document.body.innerText`))
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := exports(); len(got) != 1 || got[0].Account != "dan" {
		t.Errorf("exports: %+v", got)
	}
	if got := b.Eval(`location.pathname + location.search`); got != page {
		t.Errorf("the page after the download: %s", got)
	}
}

// TestBrowser_ConsoleGuide is TESTING 343: the explanation of the ways to
// confirm a sign-in stays on the page of an application until the
// administrator closes it; the link next to approve_mode leads to it again.
// That the mark belongs to one administrator is up to the core
// (TestGuides, internal/webapi).
func TestBrowser_ConsoleGuide(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	e.core.set(func(f *fakeCore) { appsMockupState(f); f.drafts.seen = nil })
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	app := base + appHref("wiki")
	title, closing := e.text("apps.guide.title"), e.text("apps.guide.close")
	for range 2 {
		b.Open(app)
		if !shows(t, b, title) || !shows(t, b, closing) {
			t.Fatalf("the explanation is not on the page\n%s\n%s", b.Eval(`location.href`), b.Eval(`document.body.innerText`))
		}
	}
	b.Loaded(func() {
		b.Eval(`(function(){document.querySelector('form[action="` + pathAppGuide + `"] button').click();return ''})()`)
	})
	if got := b.Eval(`location.pathname + location.search`); got != appHref("wiki") || shows(t, b, title) {
		t.Fatalf("after closing: %s, still shown %v", got, shows(t, b, title))
	}
	b.Open(app)
	if shows(t, b, title) {
		t.Error("the closed explanation is back")
	}
	b.Open(base + pathConfigEdit + "?key=profile.wiki.approve_mode")
	b.Loaded(func() {
		b.Eval(`(function(){Array.from(document.querySelectorAll('main a')).find(function (a) { return a.textContent === ` + jsString(t, e.text("apps.guide.link")) + `; }).click();return ''})()`)
	})
	if !shows(t, b, title) || shows(t, b, closing) || b.Eval(`String(document.querySelector(':target').id)`) != "guide" {
		t.Errorf("the link: %s", b.Eval(`location.href`))
	}
}

// TestBrowser_PasswordWarning is TESTING 505: the warning about the Insigno
// password follows the choice in the form of the changes of an application
// and the value typed into the page of its key.
func TestBrowser_PasswordWarning(t *testing.T) {
	const key = "profile.wiki.password"
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	e.core.set(func(f *fakeCore) {
		appsMockupState(f)
		f.con.passwords = map[string]core.AppValues{"wiki": {Password: ptr(core.AppTakesMain), AppPassword: ptr(core.AppGenerated), AppPasswordMaxAgeS: ptr(int64(0))}}
		f.drafts.keys = map[string]core.KeyInfo{
			key:                 {Key: key, Type: "string", Value: `"per_profile"`, Critical: true},
			"profile.wiki.auth": {Key: "profile.wiki.auth", Type: "string", Value: `"local"`, Critical: true},
		}
		f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute), config: samplePermitConfig()}
	})
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	text := e.text("capp.field.password_warning")
	steps := func(page, field string, opened bool, values map[string]bool) {
		t.Helper()
		b.Open(base + page)
		if got := shows(t, b, text); got != opened {
			t.Errorf("%s as opened: shown %v\n%s", page, got, b.Eval(`document.body.innerText`))
		}
		for range 2 { // there and back again
			for value, want := range values {
				b.Fill(field, value)
				if got := shows(t, b, text); got != want {
					t.Errorf("%s, %q: shown %v", page, value, got)
				}
			}
		}
	}
	choices := map[string]bool{core.AppTakesMain: true, core.AppTakesPerProfile: false, core.AppTakesMainOrProfile: true}
	steps(pathAppEdit+"?name=wiki", fPassword, true, choices)
	choices[" main "], choices["mai"], choices[""] = true, false, false
	steps(editHref(key), "value", false, choices)
}

// TestBrowser_HeldNames is TESTING 680 in a browser: nobody chosen asks for a
// choice, the chosen row alone is decided, two presses ask the core once, and
// the page says what became of it.
func TestBrowser_HeldNames(t *testing.T) {
	e, base, spki := consoleSite(t)
	e.core.realKeys(60)
	e.core.set(func(f *fakeCore) { f.role, f.heldNames = core.RoleAdmin, sampleNames() })
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathSignIn)
	fillSignIn(b)
	b.Submit("otp")
	press := func(as string, times int) {
		t.Helper()
		b.Loaded(func() {
			b.Eval(`(function(){var k=document.querySelector('button[name="as"][value="` + as + `"]');for(var i=0;i<` + strconv.Itoa(times) + `;i++)k.click();return ''})()`)
		})
	}
	b.Open(base + pathHeld)
	press("same", 1)
	if !shows(t, b, e.text("held.choose")) || e.core.called("names ") != 0 {
		t.Fatalf("nobody chosen: calls %v\n%s", e.core.calls, b.Eval(`document.body.innerText`))
	}
	b.Eval(`(function(){document.querySelector('input[name="names"][value="k-new:k-old"]').click();return ''})()`)
	press("same", 2)
	if got := b.Eval(`location.pathname+location.search`); got != pathHeld+"?notice=held-same" || !shows(t, b, e.text(doneKeys["held-same"])) {
		t.Errorf("after the decision: %s\n%s", got, b.Eval(`document.body.innerText`))
	}
	if n := e.core.called("names same [{k-new k-old}]"); n != 1 || e.core.called("names ") != 1 {
		t.Errorf("the core was asked %d times; calls: %v", n, e.core.calls)
	}
	if got := b.Eval(`[].map.call(document.querySelectorAll('input[name="names"]'),function(c){return c.value}).join(' ')`); got != "k-new2:k-old2 k-new2:k-old3" {
		t.Errorf("accounts that still wait: %s", got)
	}
}
