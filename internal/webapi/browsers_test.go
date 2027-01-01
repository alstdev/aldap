package webapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sync"
	"testing"
	"time"

	"aldap/internal/browsers"
	"aldap/internal/config"
	"aldap/internal/totp"
)

// fakeBrowsers notes what is recorded; err refuses it.
type fakeBrowsers struct {
	mu   sync.Mutex
	set  browsers.Settings
	got  []learned
	err  error
	full bool
	now  func() time.Time
}

type learned struct {
	place string
	acct  browsers.Account
	seen  browsers.Seen
}

func (f *fakeBrowsers) Settings() browsers.Settings { return f.set }

func (f *fakeBrowsers) Learn(place string, acct browsers.Account, b browsers.Seen) (time.Time, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return time.Time{}, f.err
	}
	f.got = append(f.got, learned{place, acct, b})
	if f.full {
		return time.Time{}, nil
	}
	return f.now().Add(f.set.Idle), nil
}

func (f *fakeBrowsers) Knows(place, account, id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.ContainsFunc(f.got, func(l learned) bool { return l.place == place && l.acct.Key == account && l.seen.ID == id })
}

func (f *fakeBrowsers) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.got)
}

func newFakeBrowsers() *fakeBrowsers {
	return &fakeBrowsers{set: browsers.Settings{Portal: browsers.ModeLearn, Console: browsers.ModeLearn, Max: 5, Idle: 90 * 24 * time.Hour}}
}

func withBrowsers(f *fakeBrowsers) envOpt {
	return func(_ *config.Web, _ *config.Ratelimit, o *Options) { o.Browsers, f.now = f, o.Now }
}

// informed is a section where key has read version 1, which names the term
// of days.
func informed(days int, keys ...string) *fakePrivacy {
	p := newFakePrivacy(1)
	p.named = map[int]int{1: days}
	for _, k := range keys {
		p.read[k] = []int{1}
	}
	return p
}

// userCode finishes the sign-in of an account with 2FA.
func (e *env) userCode(l PortalLogin) PortalLogin {
	e.t.Helper()
	r := e.page(l, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
	var out PortalLogin
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil {
		e.t.Fatalf("the code: %d %s", r.status, r.body)
	}
	return out
}

// TestBrowsers_Portal is TESTING 360 and 362 for the user page: only a
// sign-in with the password and the code records the browser, and only
// once the person has read a notice that names it.
func TestBrowsers_Portal(t *testing.T) {
	t.Parallel()
	f := newFakeBrowsers()
	p := informed(90, "k-victor", "k-uma")
	e, _ := pageEnv(t, withPrivacy(p), withBrowsers(f))

	first := e.keySignIn("victor", victorPass, testKey, browserIP)
	if first.Step != StepTOTP || first.Trusted != nil || f.count() != 0 {
		t.Fatalf("the password alone: %+v, %d browsers", first.PortalSession, f.count())
	}
	l := e.userCode(first)
	if l.Trusted == nil || l.Trusted.Key != testKey.id || !l.Trusted.Until.Equal(e.clk.now().Add(90*24*time.Hour)) {
		t.Fatalf("the answer of the code: %+v", l.Trusted)
	}
	raw, err := testKey.priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	got := f.got[0]
	if f.count() != 1 || got.place != browsers.PlacePortal || got.acct != (browsers.Account{Key: "k-victor", Name: "victor"}) ||
		got.seen.ID != testKey.id || !bytes.Equal(got.seen.Key, raw) {
		t.Fatalf("recorded: %+v", f.got)
	}
	// Every page of the session names the key.
	if x, r := e.view(l); x.Trusted == nil || x.Trusted.Key != testKey.id {
		t.Errorf("the session: %s", r.body)
	}

	// Without 2FA nothing is recorded, whatever the person has read.
	if l := e.keySignIn("uma", umaPass, testKey, browserIP); l.Step != "" || l.Trusted != nil {
		t.Errorf("sign-in without 2FA: %+v", l.PortalSession)
	}
	// A browser without scripts sends no key.
	e.clk.add(totp.Period)
	if l := e.userCode(e.keySignIn("victor", victorPass, browserKey{}, browserIP)); l.Trusted != nil {
		t.Error("a sign-in without a key of the browser is trusted")
	}
	if f.count() != 1 {
		t.Errorf("%d browsers recorded", f.count())
	}
	if bytes.Contains(e.logs.Bytes(), []byte(testKey.id)) || bytes.Contains(e.logs.Bytes(), []byte(testKey.text)) {
		t.Error("the log holds the key of the browser")
	}
}

// The code typed with the password, and the code checked before the
// password of the directory, count as well.
func TestBrowsers_PortalCodeAtOnce(t *testing.T) {
	t.Parallel()
	f := newFakeBrowsers()
	login := func(e *env) PortalLogin {
		r := e.page(PortalLogin{}, "POST", "login", PortalLoginRequest{Username: "victor", Password: victorPass, Code: e.codeOf(victorSecret), Key: testKey.text})
		var l PortalLogin
		if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil {
			t.Fatalf("sign-in: %d %s", r.status, r.body)
		}
		return l
	}
	e, _ := pageEnv(t, withPrivacy(informed(90, "k-victor")), withBrowsers(f))
	if l := login(e); l.Trusted == nil || f.count() != 1 {
		t.Errorf("own password: %+v", l.PortalSession)
	}
	e, _ = codesEnv(t, withPrivacy(informed(90, "k-victor")), withBrowsers(f))
	if l := login(e); !l.DirectoryPassword || l.Trusted == nil || f.count() != 2 {
		t.Errorf("password of the directory: %+v", l.PortalSession)
	}
}

// TESTING 362: nothing is recorded before the person has read a version
// that names the browsers for the term in force, and the version read in
// this sign-in counts from the next one.
func TestBrowsers_Informed(t *testing.T) {
	t.Parallel()
	old := informed(90, "k-victor")
	old.named = nil // read before the notice named the browsers
	longer := informed(90, "k-victor")
	f90, f180 := newFakeBrowsers(), newFakeBrowsers()
	f180.set.Idle = 180 * 24 * time.Hour
	for _, tt := range []struct {
		name string
		p    *fakePrivacy
		f    *fakeBrowsers
	}{
		{"no notice is published", newFakePrivacy(0), f90},
		{"a version without the browsers", old, f90},
		{"a version with a shorter term", longer, f180},
	} {
		e, _ := pageEnv(t, withPrivacy(tt.p), withBrowsers(tt.f))
		if l := e.userCode(e.keySignIn("victor", victorPass, testKey, browserIP)); l.Trusted != nil || tt.f.count() != 0 {
			t.Errorf("%s: %+v, %d browsers", tt.name, l.PortalSession, tt.f.count())
		}
	}

	f := newFakeBrowsers()
	e, _ := pageEnv(t, withPrivacy(informed(90)), withBrowsers(f))
	l := e.userCode(e.keySignIn("victor", victorPass, testKey, browserIP))
	if l.Step != StepNotice {
		t.Fatalf("a notice nobody has read: %+v", l.PortalSession)
	}
	r := e.page(l, "POST", "notice", NoticeAckRequest{Version: 1})
	var after PortalSession
	if r.status != http.StatusOK || json.Unmarshal(r.body, &after) != nil || after.Trusted != nil || f.count() != 0 {
		t.Fatalf("the notice: %d %s, %d browsers", r.status, r.body, f.count())
	}
	e.clk.add(totp.Period)
	if l := e.userCode(e.keySignIn("victor", victorPass, testKey, browserIP)); l.Trusted == nil || f.count() != 1 {
		t.Errorf("the next sign-in: %+v", l.PortalSession)
	}
}

// Over the limit, and while the store does not answer, the sign-in goes on
// and the key goes with the session.
func TestBrowsers_NotRecorded(t *testing.T) {
	t.Parallel()
	for name, set := range map[string]func(*fakeBrowsers, *fakePrivacy){
		"over the limit":  func(f *fakeBrowsers, _ *fakePrivacy) { f.full = true },
		"the store fails": func(f *fakeBrowsers, _ *fakePrivacy) { f.err = errors.New("not available") },
		"the mode is off": func(f *fakeBrowsers, _ *fakePrivacy) {
			f.set.Portal, f.set.Console = browsers.ModeOff, browsers.ModeOff
		},
	} {
		f, p := newFakeBrowsers(), informed(90, "k-victor")
		set(f, p)
		e, _ := pageEnv(t, withPrivacy(p), withBrowsers(f))
		if l := e.userCode(e.keySignIn("victor", victorPass, testKey, browserIP)); l.Step != "" || l.Trusted != nil {
			t.Errorf("%s: %+v", name, l.PortalSession)
		}
		if f.set.Portal == browsers.ModeOff && f.count() != 0 {
			t.Errorf("%s: recorded", name)
		}
	}
}

// TestBrowsers_Console: an administrator of the directory signs in with
// the password and the code at once, and the page tells about the browser
// under the form; the emergency administrator is never recorded.
func TestBrowsers_Console(t *testing.T) {
	t.Parallel()
	f := newFakeBrowsers()
	e, _ := dirEnv(t, withPrivacy(newFakePrivacy(0)), withBrowsers(f))
	e.clk.add(totp.Period)
	r := e.dirLogin("alice", alicePass, e.codeOf(aliceSecret))
	var l Login
	if r.status != http.StatusOK || json.Unmarshal(r.body, &l) != nil || l.Trusted == nil || l.Trusted.Key != testKey.id {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	if f.count() != 1 || f.got[0].place != browsers.PlaceConsole || f.got[0].acct != (browsers.Account{Key: "k-alice", Name: "alice"}) {
		t.Fatalf("recorded: %+v", f.got)
	}
	r = e.do(req{method: "GET", path: adminPrefix + "session", token: adminToken, session: l.Session})
	var s SessionInfo
	if json.Unmarshal(r.body, &s) != nil || s.Trusted == nil {
		t.Errorf("the session: %s", r.body)
	}
	if l := e.login(); l.Trusted != nil || f.count() != 1 {
		t.Errorf("the emergency administrator: %+v", l.Trusted)
	}
}

// TESTING 362: the pages learn how long a browser is kept only where one
// is recorded.
func TestBrowsers_Info(t *testing.T) {
	t.Parallel()
	days := func(e *env) (page, console int) {
		var p PortalInfo
		if err := json.Unmarshal(e.page(PortalLogin{}, "GET", "info", nil).body, &p); err != nil {
			t.Fatal(err)
		}
		var a AdminInfo
		if err := json.Unmarshal(e.do(req{method: "GET", path: adminPrefix + "info", token: adminToken}).body, &a); err != nil {
			t.Fatal(err)
		}
		return p.BrowserDays, a.BrowserDays
	}
	off := func(portal, console string) *fakeBrowsers {
		f := newFakeBrowsers()
		f.set.Portal, f.set.Console = portal, console
		return f
	}
	section := withPrivacy(newFakePrivacy(0))
	for _, tt := range []struct {
		name          string
		opts          []envOpt
		page, console int
	}{
		{"learning", []envOpt{section, withBrowsers(newFakeBrowsers()), withDirectory(newFakeDir())}, 90, 90},
		{"the user page only", []envOpt{section, withBrowsers(off(browsers.ModeLearn, browsers.ModeOff)), withDirectory(newFakeDir())}, 90, 0},
		{"the admin panel only", []envOpt{section, withBrowsers(off(browsers.ModeOff, browsers.ModeLearn)), withDirectory(newFakeDir())}, 0, 90},
		{"only the emergency administrator", []envOpt{section, withBrowsers(newFakeBrowsers())}, 90, 0},
		{"no section", []envOpt{withBrowsers(newFakeBrowsers()), withDirectory(newFakeDir())}, 0, 0},
		{"no store", []envOpt{withDirectory(newFakeDir())}, 0, 0},
	} {
		e, _ := pageEnv(t, tt.opts...)
		if page, console := days(e); page != tt.page || console != tt.console {
			t.Errorf("%s: %d on the user page, %d in the admin panel", tt.name, page, console)
		}
	}
}
