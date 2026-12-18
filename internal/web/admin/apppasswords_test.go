package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// withAppPasswords gives the sample card two passwords of applications:
// chat, used, and mail, set by the user and no longer taken.
func withAppPasswords(e *env) {
	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.AppPasswords = []core.UserAppPassword{
			{Profile: "chat", Title: "Team chat", Kind: "generated", Set: day(11, 2, 9, 0), Last: ptr(day(12, 9, 8, 30))},
			{Profile: "mail", Title: "Mail", Kind: "own", Set: day(11, 20, 9, 0), Unused: true},
		}
		f.cards[dnKoval] = c
	})
}

// attrEscape writes an address as html/template does in an attribute.
var attrEscape = strings.NewReplacer("&", "&amp;", "+", "&#43;")

// revokeOpen is the address of the confirmation of a revocation.
func revokeOpen(profile string) string {
	v := url.Values{"open": {openAppPasswords}}
	if profile != "" {
		v.Set("profile", profile)
	}
	return cardHref(dnKoval) + "&" + v.Encode()
}

// TestAppPasswords_Card: the card lists the passwords of applications
// without a secret; every role sees them, only operator and admin revoke,
// and a revocation is confirmed first (SPEC §31.5).
func TestAppPasswords_Card(t *testing.T) { //nolint:paralleltest // environments are made in a loop: serial subtests bound the memory (CLAUDE.md, lessons)
	for _, lang := range []string{"en", "uk"} {
		for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
			t.Run(lang+" "+role, func(t *testing.T) {
				e := actionEnv(t, role)
				e.lang = langHeader[lang]
				withAppPasswords(e)
				r := e.get(cardHref(dnKoval))
				if r.Code != http.StatusOK {
					t.Fatalf("%d", r.Code)
				}
				webtest.CheckNoInline(t, lang+" "+role, r.body)
				e.has(r, "user.app_passwords.title", "user.app_passwords.generated", "user.app_passwords.own", "user.app_passwords.never",
					"user.app_passwords.unused", "user.app_passwords.unused_note")
				for _, s := range []string{"Team chat", ">chat<", ">mail<", `datetime="2026-11-02T09:00:00Z"`, `datetime="2026-12-09T08:30:00Z"`} {
					if !strings.Contains(r.body, s) {
						t.Errorf("the card lacks %q", s)
					}
				}
				if strings.Contains(r.body, `action="`+pathAppPasswordRevoke+`"`) {
					t.Error("the card revokes with one click")
				}
				operator := role != core.RoleViewer
				if got := strings.Contains(r.body, `href="`+attrEscape.Replace(revokeOpen("chat"))+`"`); got != operator {
					t.Errorf("the revocation of one password offered: %v", got)
				}
				if operator {
					e.has(r, "user.app_passwords.revoke", "user.app_passwords.revoke_all")
				} else {
					e.hasNot(r, "user.app_passwords.revoke_all")
				}
			})
		}
	}
	// Without passwords of applications the card has no such section.
	e := actionEnv(t, core.RoleOperator)
	if strings.Contains(e.get(cardHref(dnKoval)).body, `id="apw-h"`) {
		t.Error("a section without passwords")
	}
}

// TestAppPasswords_Confirm: the confirmation names one application or
// every one; it is not shown for a password the account does not have,
// for every password of an account with one, or for the role viewer.
func TestAppPasswords_Confirm(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleOperator)
	withAppPasswords(e)
	r := e.get(revokeOpen("chat"))
	if !strings.Contains(r.body, `action="`+pathAppPasswordRevoke+`"`) || !strings.Contains(r.body, `name="profile" value="chat"`) ||
		strings.Contains(r.body, `name="all"`) || !strings.Contains(r.body, "Revoke the password of Team chat?") {
		t.Error("the confirmation of one password")
	}
	e.has(r, "user.app_passwords.warning", "user.app_passwords.submit", "action.cancel")
	r = e.get(revokeOpen(""))
	if !strings.Contains(r.body, `name="all" value="1"`) || strings.Contains(r.body, `name="profile"`) {
		t.Error("the confirmation of every password")
	}
	e.has(r, "user.app_passwords.confirm_all")
	for _, pg := range []string{revokeOpen("files")} {
		if r := e.get(pg); r.Code != http.StatusOK || strings.Contains(r.body, `action="`+pathAppPasswordRevoke+`"`) {
			t.Errorf("%s: %d, or a confirmation of a password the account does not have", pg, r.Code)
		}
	}
	// One password is revoked with its own button only.
	e.core.set(func(f *fakeCore) {
		c := f.cards[dnKoval]
		c.AppPasswords = c.AppPasswords[:1]
		f.cards[dnKoval] = c
	})
	r = e.get(revokeOpen(""))
	if strings.Contains(r.body, `action="`+pathAppPasswordRevoke+`"`) {
		t.Error("revoke all with one password")
	}
	e.hasNot(r, "user.app_passwords.revoke_all")
	// A viewer gets no confirmation.
	v := actionEnv(t, core.RoleViewer)
	withAppPasswords(v)
	if r := v.get(revokeOpen("chat")); r.Code != http.StatusOK || strings.Contains(r.body, `action="`+pathAppPasswordRevoke+`"`) {
		t.Errorf("viewer: %d, or a confirmation", r.Code)
	}
	// Addresses the card never links.
	for _, pg := range []string{cardHref(dnKoval) + "&profile=chat", cardHref(dnKoval) + "&open=block&profile=chat",
		revokeOpen(strings.Repeat("a", maxProfileLen+1))} {
		if r := e.get(pg); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", pg, r.Code)
		}
	}
}

// TestAppPasswords_Revoke: one password or every one is revoked by the
// core; the card then says so and shows what is left. A form that names
// both or neither is refused: a lost field never revokes every password.
func TestAppPasswords_Revoke(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleOperator)
		e.lang = langHeader[lang]
		withAppPasswords(e)
		r := e.act(pathAppPasswordRevoke, url.Values{"account": {dnKoval}, "profile": {"chat"}})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != cardHref(dnKoval)+"&notice=app-password-revoked" ||
			e.core.called("app-password-revoke "+dnKoval+" chat") != 1 {
			t.Fatalf("%s one: %d %q; calls %v", lang, r.Code, r.Header().Get("Location"), e.core.calls)
		}
		r = e.get(r.Header().Get("Location"))
		e.has(r, "done.app_password_revoked")
		if strings.Contains(r.body, "Team chat") || !strings.Contains(r.body, ">mail<") {
			t.Errorf("%s: the card after the revocation", lang)
		}
		// The same form again: somebody else was faster.
		r = e.act(pathAppPasswordRevoke, url.Values{"account": {dnKoval}, "profile": {"chat"}})
		if r.Header().Get("Location") != cardHref(dnKoval)+"&notice=changed" {
			t.Errorf("%s again: %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		r = e.act(pathAppPasswordRevoke, url.Values{"account": {dnKoval}, "all": {"1"}})
		if r.Header().Get("Location") != cardHref(dnKoval)+"&notice=app-passwords-revoked" || e.core.called("app-password-revoke "+dnKoval+" all") != 1 {
			t.Errorf("%s all: %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		r = e.get(r.Header().Get("Location"))
		e.has(r, "done.app_passwords_revoked")
		if strings.Contains(r.body, `id="apw-h"`) {
			t.Errorf("%s: the card shows the section without passwords", lang)
		}
	}
	e := actionEnv(t, core.RoleAdmin)
	withAppPasswords(e)
	for _, form := range []url.Values{
		{"account": {dnKoval}},
		{"account": {dnKoval}, "all": {"0"}},
		{"account": {dnKoval}, "profile": {"chat"}, "all": {"1"}},
		{"account": {dnKoval}, "profile": {strings.Repeat("a", maxProfileLen+1)}},
		{"profile": {"chat"}},
	} {
		if r := e.act(pathAppPasswordRevoke, form); r.Code != http.StatusBadRequest || e.core.called("app-password-revoke ") != 0 {
			t.Errorf("%v: %d; calls %v", form, r.Code, e.core.calls)
		}
	}
}

// TestAppPasswords_Standalone: the card of a user of the own directory
// has the same section and the same confirmation.
func TestAppPasswords_Standalone(t *testing.T) {
	t.Parallel()
	e := dirEnv(t, "en")
	e.core.set(func(f *fakeCore) {
		c := f.dir.cards[idKoval]
		acct := *c.Account
		acct.AppPasswords = []core.UserAppPassword{{Profile: "chat", Title: "Team chat", Kind: "generated", Set: day(11, 2, 9, 0)}}
		c.Account = &acct
		f.dir.cards[idKoval] = c
	})
	r := e.get(dirUserHref(idKoval))
	if r.Code != http.StatusOK || !strings.Contains(r.body, `id="apw-h"`) || !strings.Contains(r.body, "Team chat") {
		t.Fatalf("%d, or no section", r.Code)
	}
	webtest.CheckNoInline(t, "standalone", r.body)
	r = e.get(dirUserHref(idKoval) + "&" + url.Values{"open": {openAppPasswords}, "profile": {"chat"}}.Encode())
	if !strings.Contains(r.body, `action="`+pathAppPasswordRevoke+`"`) || !strings.Contains(r.body, `name="profile" value="chat"`) {
		t.Error("no confirmation on the card of the directory")
	}
}
