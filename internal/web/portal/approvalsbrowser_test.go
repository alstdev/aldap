//go:build browser

package portal

// This file: «Sign-in requests» in a real browser: the list that follows
// what waits, the signed answers and the notifications (SPEC §36.3, §36.6,
// TESTING 311, 359).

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

// signedAnswer makes the fake core check the signature of an answer with
// the key of the sign-in; the forms of the page are the only subjects.
func (e *env) signedAnswer(subject string) { e.signedAs("approval", subject) }

// signedAs is signedAnswer for any action of the page.
func (e *env) signedAs(action, subject string) {
	e.core.browserSigns = func(p core.ActionProof) error {
		e.core.signs = append(e.core.signs, p)
		raw, err := base64.RawURLEncoding.DecodeString(e.core.key)
		if err != nil || p.Signature == "" {
			return coreError(http.StatusForbidden, "action_unsigned")
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
		sig, sigErr := base64.RawURLEncoding.DecodeString(p.Signature)
		h := sha256.Sum256([]byte("aldap page action\n" + p.Challenge + "\n" + action + "\n" + subject))
		if err != nil || sigErr != nil || len(sig) != 64 || !ecdsa.Verify(pub, h[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:])) {
			return core.ErrSession
		}
		return nil
	}
}

const shownRequests = `Array.from(document.querySelectorAll('[data-request]')).map(function (r) { return r.id; }).join(' ')`

func pressAnswer(answer string) string {
	return `(function(){document.querySelector('[data-request] input[name="answer"][value="` + answer + `"]').form.querySelector('button').click();return ''})()`
}

// TestBrowser_Approvals: a link to a request leads through the sign-in to
// the request; a new request appears by itself; the answer is signed; a
// request that is over leaves the page.
func TestBrowser_Approvals(t *testing.T) {
	e, base, spki := signedInSite(t)
	withRequests(e, requestOne)
	e.signedAnswer(core.AnswerApprove + ":" + requestOne)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Open(base + pathApprove + "#" + requestOne)
	if got := b.Eval(`location.pathname`); got != pathSignIn {
		t.Fatalf("a link without a session: %s", got)
	}
	b.Fill("username", testUser)
	b.Fill("password", testPassword)
	b.Submit("password")
	b.Fill("otp", testCode)
	b.Submit("otp")
	b.Wait("the request of the link", `String(location.pathname + location.hash === '`+pathApprove+"#"+requestOne+`')`)
	if got := b.Eval(`String(document.querySelector(':target') !== null)`); got != "true" {
		t.Error("the request of the link is not marked")
	}
	extended := e.core.called("session")

	withRequests(e, requestOne, requestTwo)
	b.Wait("the new request", `String(`+shownRequests+` === '`+requestOne+" "+requestTwo+`')`)
	b.Wait("the address of the page", `String(location.pathname + location.search + location.hash === '`+pathApprove+"#"+requestOne+`')`)
	if n := e.core.called("session"); n != extended {
		t.Errorf("the page extended the session %d times by itself", n-extended)
	}
	// A press right after the list moved answers nothing.
	withRequests(e, requestTwo, requestOne)
	b.Eval(`(function(){var at=performance.timeOrigin;window.name=String(at);return ''})()`)
	b.Wait("the list in another order", `String(`+shownRequests+` === '`+requestTwo+" "+requestOne+`')`)
	if got := b.Eval(`(function(){
  if (performance.now() > 600) { return 'late'; }
  var form = document.querySelector('[data-request] form');
  var sent = form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
  return sent ? 'sent' : 'stopped';
})()`); got == "sent" {
		t.Error("a press right after the change went on")
	}
	b.Wait("the page to settle", settled)
	withRequests(e, requestOne)
	b.Wait("the request that is over", `String(`+shownRequests+` === '`+requestOne+`')`)
	b.Wait("the page to settle", settled)
	b.Loaded(func() { b.Eval(pressAnswer(core.AnswerApprove)) })
	if got := b.Eval(`document.body.innerText`); !strings.Contains(got, e.text("portal.approvals.approved")) || !strings.Contains(got, e.text("portal.approvals.none")) {
		t.Fatalf("after the answer:\n%s", got)
	}
	e.core.set(func(f *fakeCore) {
		if len(f.answers) != 1 || f.answers[0] != core.AnswerApprove+":"+requestOne {
			t.Errorf("answers %q", f.answers)
		}
	})

	// The session ends while the page is open: the sign-in.
	e.core.set(func(f *fakeCore) { f.signedIn = false })
	b.Wait("the sign-in", `String(location.pathname === '`+pathSignIn+`')`)
}

// TestBrowser_ApprovalNotifications: the browser tells once about a new
// request, only when the person allowed it and looks at another page, and
// names the application alone.
func TestBrowser_ApprovalNotifications(t *testing.T) {
	e, base, spki := signedInSite(t)
	withRequests(e)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Call(b.Session(), "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": `
window.Notification = function (title, options) {
  var told = JSON.parse(sessionStorage.getItem('test-told') || '[]');
  told.push(title + '|' + options.body + '|' + options.tag);
  sessionStorage.setItem('test-told', JSON.stringify(told));
};
window.Notification.permission = sessionStorage.getItem('test-permission') || 'default';
window.Notification.requestPermission = function (done) {
  sessionStorage.setItem('test-permission', 'granted');
  window.Notification.permission = 'granted';
  done('granted');
};
document.hasFocus = function () { return sessionStorage.getItem('test-focus') !== 'away'; };`}, nil)
	signInPageOf(b, base)
	b.Open(base + pathApprove)
	if got := b.Eval(`String(document.querySelector('[data-notify]').hidden)`); got != "false" {
		t.Fatal("no button for the notifications")
	}
	b.Eval(`(function(){document.querySelector('[data-notify]').click();return ''})()`)
	if got := b.Eval(`[document.querySelector('[data-notify]').hidden, document.querySelector('[data-notify-on]').hidden].join()`); got != "true,false" {
		t.Errorf("after the permission: %s", got)
	}
	const told = `sessionStorage.getItem('test-told')`
	// The person looks at the page: the request is on it.
	withRequests(e, requestOne)
	b.Wait("the request", `String(`+shownRequests+` === '`+requestOne+`')`)
	if got := b.Eval(told); got != "<nil>" {
		t.Errorf("told a person who looks at the page: %s", got)
	}
	b.Eval(`(function(){sessionStorage.setItem('test-focus','away');return ''})()`)
	withRequests(e, requestOne, requestTwo)
	b.Wait("the second request", `String(`+shownRequests+` === '`+requestOne+" "+requestTwo+`')`)
	want := `["` + e.text("portal.approvals.notify.title") + `|Mail|` + requestTwo + `"]`
	if got := b.Eval(told); got != want {
		t.Errorf("told %s, want %s", got, want)
	}
	// The list changes once more: nothing is told twice.
	withRequests(e, requestTwo)
	b.Wait("the first request to go", `String(`+shownRequests+` === '`+requestTwo+`')`)
	if got := b.Eval(told); got != want {
		t.Errorf("told %s, want %s", got, want)
	}
}

// settled tells whether the page takes a press: it takes none for 0.7
// seconds after it opened again (setUpRequests of aldap.js), counted from
// its script, which on a busy machine runs long after the start of the
// navigation. The event DOMContentLoaded comes after the script.
const settled = `(function () {
  var ready = performance.getEntriesByType('navigation')[0].domContentLoadedEventEnd;
  return String(ready > 0 && performance.now() - ready > 800);
})()`

// TestBrowser_ApprovalsAhead is TESTING 350, 351 and 359 in the browser:
// opening and closing sign-in and «This was not me» are signed for exactly
// that application or sign-in, and a sign-in that comes meanwhile appears
// by itself.
func TestBrowser_ApprovalsAhead(t *testing.T) {
	e, base, spki := signedInSite(t)
	withWindows(e)
	b := webtest.StartBrowser(t, testHost, spki)
	signInPageOf(b, base)
	b.Open(base + pathHome)
	b.Loaded(func() { b.Eval(`(function(){document.querySelector('a[href="/approve#open"]').click();return ''})()`) })
	if got := b.Eval(`location.pathname + location.hash`); got != pathApprove+"#open" {
		t.Fatalf("the home page leads to %s", got)
	}
	press := func(action, digest string) {
		t.Helper()
		e.signedAs(action, digest)
		b.Wait("the page to settle", settled)
		b.Loaded(func() {
			b.Eval(`(function(){document.querySelector('form[data-page-sign="` + action + `"][data-sign-digest="` + digest + `"] button').click();return ''})()`)
		})
		if got := b.Eval(`location.pathname`); got != pathApprove {
			t.Fatalf("after %s: %s", digest, got)
		}
	}
	press("approval-window", "open:router")
	press("approval-window", "close:switch")
	e.core.set(func(f *fakeCore) {
		f.approvals.SignIns = append([]core.PortalSignIn{{ID: strings.Repeat("3", 32), Title: "Router", ClientIP: "198.51.100.9", At: testNow, Count: 1}}, f.approvals.SignIns...)
	})
	b.Wait("the new sign-in", `String(document.body !== null && document.body.innerText.indexOf('198.51.100.9') !== -1)`)
	press("approval", "not_me:"+strings.Repeat("3", 32))
	e.core.set(func(f *fakeCore) {
		if len(f.signs) < 3 {
			t.Errorf("%d signed actions", len(f.signs))
		}
		if w := f.approvals.Windows; w[0].OpenUntil == nil || w[1].OpenUntil != nil {
			t.Errorf("open and close: %+v", w)
		}
		if len(f.answers) != 1 || f.answers[0] != "disown:"+strings.Repeat("3", 32) {
			t.Errorf("answers %q", f.answers)
		}
	})
}

// TestBrowser_ApprovalsWithoutScripts: the page works by its button alone,
// and an answer says what it needs.
func TestBrowser_ApprovalsWithoutScripts(t *testing.T) {
	e, base, spki := signedInSite(t)
	withRequests(e, requestOne)
	b := webtest.StartBrowser(t, testHost, spki)
	b.Scripts(false)
	signInPageOf(b, base)
	b.Open(base + pathApprove)
	got := b.Eval(`document.body.innerText`)
	if !strings.Contains(got, "Chat") || !strings.Contains(got, e.text("portal.sign.unsigned")) || !strings.Contains(got, e.text("portal.approvals.refresh")) {
		t.Errorf("the page without scripts:\n%s", got)
	}
	if strings.Contains(got, e.text("portal.approvals.notify.on")) {
		t.Error("a button that does nothing")
	}
}
