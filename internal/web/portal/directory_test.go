package portal

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// Data of the mockups of the own entry.
const (
	laptopFP  = "SHA256:Zk3uF0qL7c1m9yXo2bT4hVwR8sN6pDaE5gJiK0lMnQe"
	yubikeyFP = "SHA256:p8Q2rT5vX1zB4nC7mK0jH3gF6dS9aL2wE5yU8iO1tRs"
)

// ownEntry gives the account of the env the own entry of the mockups:
// two SSH keys and three details the person changes.
func ownEntry(e *env) { ownEntryOf(e.core) }

// ownEntryOf gives the account of a fake core the own entry of the
// mockups.
func ownEntryOf(f *fakeCore) {
	laptop := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	yubikey := time.Date(2026, 11, 14, 9, 0, 0, 0, time.UTC)
	f.account.Account, f.account.TOTP = "o.koval", true
	f.account.Directory = &core.PortalDirectory{Name: "Olena Koval", Version: 7, Keys: true,
		SSHKeys: []core.DirSSHKey{
			{Type: "ssh-ed25519", Comment: "olena@laptop", Fingerprint: laptopFP, Added: &laptop},
			{Type: ssh.KeyAlgoSKECDSA256, Comment: "olena@yubikey", Fingerprint: yubikeyFP, Added: &yubikey},
		},
		Fields: []core.PortalField{
			{Name: "room", Labels: core.DirLabels{EN: "Room", UK: "Кабінет"}, Type: core.FieldString, Values: []string{"214"}},
			{Name: "skills", Labels: core.DirLabels{EN: "Skills", UK: "Навички"}, Type: core.FieldString, Multi: true, Values: []string{"Excel", "SAP"}},
			{Name: "mentor", Labels: core.DirLabels{EN: "Mentor for newcomers", UK: "Наставник новачків"}, Type: core.FieldBoolean, Values: []string{"FALSE"}},
		}}
}

// TestOwnEntry_MatchesMockups compares the pages of the own entry with
// their mockups in both languages (SPEC §25.5, §25.6).
func TestOwnEntry_MatchesMockups(t *testing.T) {
	t.Parallel()
	cases := []struct{ mockup, path string }{
		{"portal-account-standalone.html", pathHome},
		{"portal-details.html", pathDetails},
		{"portal-add-key.html", pathKeyNew},
		{"portal-remove-key.html", pathKeyRemove + "?key=" + url.QueryEscape(laptopFP)},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			e := newEnv(t)
			e.lang = langHeader[lang]
			if lang == "uk" {
				e.core.info.SupportContacts = "[контакти з налаштувань]"
			}
			e.core.account.TOTP = true
			e.core.info.Standalone = true
			e.signIn()
			ownEntry(e)
			r := e.get(tc.path)
			name := lang + "/" + tc.mockup
			if r.Code != http.StatusOK {
				t.Fatalf("%s: status %d", name, r.Code)
			}
			webtest.CheckNoInline(t, name, r.body)
			sameText(t, name, pageText(r.body, false), mockupText(t, lang, tc.mockup), nil, nil)
		}
	}
}

// signedOwn is a signed-in env whose account has the own entry of the
// mockups and no 2FA.
func signedOwn(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	e.signIn()
	ownEntry(e)
	e.core.account.TOTP = false
	return e
}

// TestOwnEntry_NotStandalone: without an own entry the pages of its
// changes do not exist and the account screen shows none of its parts;
// without self_service_keys only the keys are hidden.
func TestOwnEntry_NotStandalone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	for _, path := range []string{pathDetails, pathKeyNew, pathKeyRemove + "?key=" + url.QueryEscape(laptopFP)} {
		if r := e.get(path); r.Code != http.StatusNotFound {
			t.Errorf("GET %s: %d", path, r.Code)
		}
		if r := e.act(strings.SplitN(path, "?", 2)[0], url.Values{"key": {laptopFP}, "current": {testPassword}, "version": {"7"}}); r.Code != http.StatusNotFound {
			t.Errorf("POST %s: %d", path, r.Code)
		}
	}
	home := e.get(pathHome)
	e.hasNot(home, "portal.keys.title", "portal.details.section")
	ownEntry(e)
	e.core.account.Directory.Keys = false
	home = e.get(pathHome)
	e.hasNot(home, "portal.keys.title")
	e.has(home, "portal.details.section")
	if r := e.get(pathKeyNew); r.Code != http.StatusNotFound {
		t.Errorf("a new key without self_service_keys: %d", r.Code)
	}
	if slices.ContainsFunc(e.core.calls, func(c string) bool { return strings.HasPrefix(c, "key-") || c == "details" }) {
		t.Errorf("a change reached the core: %v", e.core.calls)
	}
}

// TestOwnEntry_KeyNew: a key is added with the password; an empty, a
// refused or a known key is named next to the field and kept, a wrong
// password is said above the form.
func TestOwnEntry_KeyNew(t *testing.T) {
	t.Parallel()
	e := signedOwn(t)
	form := func(key, current string) url.Values { return url.Values{"key": {key}, "current": {current}} }
	r := e.act(pathKeyNew, form("  ", testPassword))
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("an empty key: %d", r.Code)
	}
	e.has(r, "portal.keys.error.empty")
	r = e.act(pathKeyNew, form("bad", testPassword))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, ">bad</textarea>") || !strings.Contains(r.body, `aria-invalid="true"`) {
		t.Fatalf("a refused key: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.keys.error.invalid")
	r = e.act(pathKeyNew, form("ssh-ed25519\r\nAAAA olena@desk", "Wrong-Password-000"))
	if r.Code != http.StatusUnauthorized || !strings.Contains(r.body, ">ssh-ed25519 AAAA olena@desk</textarea>") {
		t.Fatalf("a wrong password: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.change.failed.password")
	r = e.act(pathKeyNew, form("ssh-ed25519 AAAA olena@desk", testPassword))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=key_added" {
		t.Fatalf("adding: %d %s", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(pathHome+"?notice=key_added"), "portal.keys.new.added")
	r = e.act(pathKeyNew, form("ssh-ed25519 AAAA olena@desk", testPassword))
	if r.Code != http.StatusConflict {
		t.Fatalf("the same key: %d", r.Code)
	}
	e.has(r, "portal.keys.error.exists")
	// With 2FA the code is asked; without it the core is not called.
	e.core.account.TOTP = true
	calls := len(e.core.calls)
	if r := e.act(pathKeyNew, form("ssh-ed25519 BBBB", testPassword)); r.Code != http.StatusUnauthorized {
		t.Fatalf("without the code: %d", r.Code)
	}
	if slices.ContainsFunc(e.core.calls[calls:], func(c string) bool { return strings.HasPrefix(c, "key-add") }) {
		t.Error("a form without the code reached the core")
	}
	if r := e.act(pathKeyNew, url.Values{"key": {"ssh-ed25519 BBBB"}, "current": {testPassword}, "otp": {testCode}}); r.Code != http.StatusSeeOther {
		t.Fatalf("with the code: %d", r.Code)
	}
}

// TestOwnEntry_KeyRemove: a key is removed after the confirmation; a key
// the account does not have is not found.
func TestOwnEntry_KeyRemove(t *testing.T) {
	t.Parallel()
	e := signedOwn(t)
	if r := e.get(pathKeyRemove + "?key=SHA256:none"); r.Code != http.StatusNotFound {
		t.Fatalf("an unknown key: %d", r.Code)
	}
	home := e.get(pathHome)
	if !strings.Contains(home.body, `href="/keys/remove?key=`+url.QueryEscape(laptopFP)+`"`) {
		t.Fatalf("the account screen links no removal:\n%s", home.body)
	}
	if r := e.act(pathKeyRemove, url.Values{"key": {laptopFP}, "current": {"Wrong-Password-000"}}); r.Code != http.StatusUnauthorized {
		t.Fatalf("a wrong password: %d", r.Code)
	}
	r := e.act(pathKeyRemove, url.Values{"key": {laptopFP}, "current": {testPassword}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=key_removed" {
		t.Fatalf("removing: %d %s", r.Code, r.Header().Get("Location"))
	}
	if d := e.core.account.Directory; len(d.SSHKeys) != 1 || d.SSHKeys[0].Fingerprint != yubikeyFP {
		t.Fatalf("the keys: %+v", d.SSHKeys)
	}
	if r := e.act(pathKeyRemove, url.Values{"key": {laptopFP}, "current": {testPassword}}); r.Code != http.StatusNotFound {
		t.Fatalf("removing twice: %d", r.Code)
	}
	e.has(e.get(pathHome+"?notice=key_removed"), "portal.keys.remove.removed")
}

// TestOwnEntry_Details: the details are saved with the password; a refused
// value is named next to its field, a change made meanwhile is said, and
// the form keeps what was typed in both cases.
func TestOwnEntry_Details(t *testing.T) {
	t.Parallel()
	e := signedOwn(t)
	form := func(room, version string) url.Values {
		return url.Values{"f-room": {room}, "f-skills": {"Excel\r\nSAP\r\n\r\nSQL"}, "f-mentor": {"on"}, "version": {version}, "current": {testPassword}}
	}
	if r := e.act(pathDetails, url.Values{"f-room": {"1"}, "current": {testPassword}}); r.Code != http.StatusBadRequest {
		t.Fatalf("a form without the version: %d", r.Code)
	}
	r := e.act(pathDetails, form("bad", "7"))
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="bad"`) || !strings.Contains(r.body, `id="f-room-error"`) {
		t.Fatalf("a refused value: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.details.error.invalid")
	if !strings.Contains(r.body, e.text("portal.details.not_saved", "field", "Room")) {
		t.Error("the alert does not name the field")
	}
	r = e.act(pathDetails, form("taken", "7"))
	if r.Code != http.StatusUnprocessableEntity {
		t.Fatalf("a value of another person: %d", r.Code)
	}
	e.has(r, "portal.details.error.taken")
	r = e.act(pathDetails, form("215", "6"))
	if r.Code != http.StatusConflict || !strings.Contains(r.body, `value="215"`) || !strings.Contains(r.body, `name="version" value="7"`) {
		t.Fatalf("a stale form: %d\n%s", r.Code, r.body)
	}
	e.has(r, "portal.details.conflict")
	r = e.act(pathDetails, form("215", "7"))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathHome+"?notice=details" {
		t.Fatalf("saving: %d %s", r.Code, r.Header().Get("Location"))
	}
	d := e.core.account.Directory
	if !slices.Equal(d.Fields[0].Values, []string{"215"}) || !slices.Equal(d.Fields[1].Values, []string{"Excel", "SAP", "SQL"}) || !slices.Equal(d.Fields[2].Values, []string{"TRUE"}) {
		t.Fatalf("the saved values: %+v", d.Fields)
	}
	home := e.get(pathHome + "?notice=details")
	e.has(home, "portal.details.saved", "portal.details.yes")
	if !strings.Contains(home.body, "Excel, SAP, SQL") {
		t.Error("the account screen does not show the values")
	}
	d.Fields[0].Values = nil
	e.has(e.get(pathHome), "portal.details.empty")
}

// TestOwnEntry_Forms: the forms of the own entry need the token of the
// session and a session; nothing reaches the core without them.
func TestOwnEntry_Forms(t *testing.T) {
	t.Parallel()
	e := signedOwn(t)
	calls := len(e.core.calls)
	for _, path := range []string{pathDetails, pathKeyNew, pathKeyRemove} {
		if r := e.post(path, url.Values{"key": {laptopFP}, "current": {testPassword}, "version": {"7"}}); r.Code != http.StatusForbidden {
			t.Errorf("POST %s without the token of the session: %d", path, r.Code)
		}
	}
	if len(e.core.calls) != calls {
		t.Errorf("a form without the token reached the core: %v", e.core.calls[calls:])
	}
	anon := newEnv(t)
	for _, path := range []string{pathDetails, pathKeyNew} {
		if r := anon.get(path); r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn {
			t.Errorf("GET %s without a session: %d %s", path, r.Code, r.Header().Get("Location"))
		}
	}
}
