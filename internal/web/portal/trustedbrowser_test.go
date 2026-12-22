//go:build browser

package portal

// This file: the key of a trusted browser stays in a real browser and signs
// the next session in (SPEC §39.2, TESTING 360).

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// keptKeys lists the keys of the page: the thumbprint and until when each
// is kept, in milliseconds.
const keptKeys = `new Promise(function (resolve, reject) {
  var open = indexedDB.open('aldap-page');
  open.onerror = reject;
  open.onsuccess = function () {
    var all = open.result.transaction('keys').objectStore('keys').getAll();
    all.onerror = reject;
    all.onsuccess = function () {
      resolve(all.result.map(function (k) { return k.id + '=' + (k.until || 0); }).sort().join(' '));
    };
  };
})`

// agedKeys makes every key of the page look as if it was used last more
// than a day ago, and forgotten when over is set.
func agedKeys(over bool) string {
	return `new Promise(function (resolve, reject) {
  var open = indexedDB.open('aldap-page');
  open.onerror = reject;
  open.onsuccess = function () {
    var tx = open.result.transaction('keys', 'readwrite');
    var store = tx.objectStore('keys');
    store.getAll().onsuccess = function (e) {
      e.target.result.forEach(function (k) {
        k.created = k.used = Date.now() - 26 * 60 * 60 * 1000;
        if (` + strconv.FormatBool(over) + `) { k.until = Date.now() - 1000; }
        store.put(k);
      });
    };
    tx.oncomplete = function () { resolve(''); };
  };
})`
}

// TestBrowser_TrustedKey: once a page names the key of the session as the
// key of a trusted browser, the next sign-in sends the same key; a key
// that nobody named goes with its session, and a forgotten browser starts
// with a new key.
func TestBrowser_TrustedKey(t *testing.T) {
	e, base, spki := signedInSite(t)
	e.core.info.BrowserDays = 90
	b := webtest.StartBrowser(t, testHost, spki)
	signIn := func() string {
		t.Helper()
		b.Call(b.Session(), "Network.clearBrowserCookies", nil, nil)
		signInPageOf(b, base)
		if got := b.Eval(`location.pathname`); got != pathHome {
			t.Fatalf("after the sign-in: %s\n%s", got, b.Eval(`document.body.innerText`))
		}
		var id string
		e.core.set(func(f *fakeCore) { id = f.keyID() })
		return id
	}
	trust := func(id string, until time.Time) string {
		t.Helper()
		e.core.set(func(f *fakeCore) { f.trusted = &core.TrustedBrowser{Key: id, Until: until} })
		b.Open(base + pathHome)
		want := id + "=" + strconv.FormatInt(until.UnixMilli(), 10)
		b.Wait("the key is kept", keptKeys+`.then(function (k) { return k.indexOf(`+strconv.Quote(want)+`) >= 0; })`)
		e.core.set(func(f *fakeCore) { f.trusted = nil })
		return want
	}

	// Nobody named the first key: the next sign-in has another one.
	first := signIn()
	second := signIn()
	if first == second || first == testKeyID {
		t.Fatalf("keys of two sign-ins: %q, %q", first, second)
	}
	until := time.Now().Add(90 * 24 * time.Hour).Truncate(time.Second)
	kept := trust(second, until)
	if got := b.Eval(pageKeys); !strings.Contains(got, " private false ") {
		t.Errorf("the keys of the page: %q", got)
	}
	if got := signIn(); got != second {
		t.Errorf("the trusted browser signed in with %q, want %q", got, second)
	}
	// An earlier term, for another account of the same browser, does not
	// shorten the life of the key.
	e.core.set(func(f *fakeCore) { f.trusted = &core.TrustedBrowser{Key: second, Until: until.Add(-24 * time.Hour)} })
	b.Open(base + pathHome)
	e.core.set(func(f *fakeCore) { f.trusted = nil })
	b.Eval(agedKeys(false))
	if got := signIn(); got != second {
		t.Errorf("after a day: %q, want %q", got, second)
	}
	if got := b.Eval(keptKeys); got != kept {
		t.Errorf("the keys of ended sessions stay: %q, want %q", got, kept)
	}

	// The browser is forgotten: a new key, and the old one goes.
	b.Eval(agedKeys(true))
	third := signIn()
	if third == second || b.Eval(keptKeys) != third+"=0" {
		t.Errorf("after the term: key %q, kept %q", third, b.Eval(keptKeys))
	}

	// No browser is kept any more: a new key at each sign-in, and the kept
	// ones go a day later.
	trust(third, until)
	e.set(func() { e.core.info.BrowserDays, e.now = 0, e.now.Add(infoTTL+1) })
	fourth := signIn()
	if fourth == third || !strings.Contains(b.Eval(keptKeys), third) {
		t.Errorf("in the mode off: key %q, kept %q", fourth, b.Eval(keptKeys))
	}
	b.Eval(agedKeys(false))
	if fifth := signIn(); b.Eval(keptKeys) != fifth+"=0" {
		t.Errorf("a day after the mode off: %q", b.Eval(keptKeys))
	}
}
