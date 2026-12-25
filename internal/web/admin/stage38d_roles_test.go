package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestStage38d_AccountWithRole is the page of scenario 481: below the role
// admin the card and the list of an account with a role in the console offer
// no block, say who may and tell nothing about its password.
func TestStage38d_AccountWithRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		viewing, role string
		forms, state  bool
	}{
		{core.RoleViewer, core.RoleAdmin, false, false},
		{core.RoleOperator, core.RoleViewer, false, false},
		{core.RoleOperator, core.RoleAdmin, false, false},
		{core.RoleOperator, "", true, true},
		{core.RoleAdmin, core.RoleAdmin, true, true},
	} {
		for _, lang := range []string{"en", "uk"} {
			name := lang + ", " + tc.viewing + " viewing " + tc.role
			e := actionEnv(t, tc.viewing)
			e.lang = langHeader[lang]
			e.core.set(func(f *fakeCore) {
				for _, dn := range []string{dnKoval, dnBlocked} {
					c := f.cards[dn]
					c.PanelRole = tc.role
					f.cards[dn] = c
				}
				u := &f.users.Users[1]
				if *u = shownTo(tc.viewing, core.UserCard{User: *u}).User; tc.role != "" && !tc.state {
					u.Restricted, u.OwnPassword, u.PasswordSet = true, false, nil
				}
			})
			free, blocked := e.get(cardHref(dnKoval)), e.get(cardHref(dnBlocked))
			webtest.CheckNoInline(t, name, free.body)
			if got := strings.Contains(free.body, e.text("user.block.open")); got != tc.forms {
				t.Errorf("%s: the card offers a block: %v, want %v", name, got, tc.forms)
			}
			if got := strings.Contains(blocked.body, `action="`+pathUnblock+`"`); got != tc.forms {
				t.Errorf("%s: the card offers to unblock: %v, want %v", name, got, tc.forms)
			}
			for _, r := range []resp{free, blocked} {
				if got := strings.Contains(r.body, e.text("user.block.admin_role")); got != (tc.viewing == core.RoleOperator && !tc.forms) {
					t.Errorf("%s: the card says who blocks: %v", name, got)
				}
				if got := strings.Contains(r.body, e.text("user.password.admin_only")); got == tc.state {
					t.Errorf("%s: the card says who sees the password: %v", name, got)
				}
			}
			none := e.text("users.password.none")
			if strings.Contains(free.body, none) && !tc.state {
				t.Errorf("%s: the card says that there is no password", name)
			}
			row := tableRow(t, e.get(pathUsers).body, "o.koval")
			hidden := 2 // the password and the 2FA
			if tc.viewing == core.RoleViewer {
				hidden = 1 // the role has no column of the 2FA
			}
			if got := strings.Count(row, ">—<") == hidden && !strings.Contains(row, none); got == tc.state {
				t.Errorf("%s: the list hides the password: %v\n%s", name, got, row)
			}
		}
	}
}

// tableRow is the row of a table with the account name.
func tableRow(t *testing.T, body, name string) string {
	t.Helper()
	for _, row := range strings.Split(body, "<tr>") {
		if strings.Contains(row, ">"+name+"<") {
			return row
		}
	}
	t.Fatalf("no row of %s", name)
	return ""
}

// TestStage38d_BlockOfAdmin: a block an administrator set has no button for
// an operator, a block of an operator has one.
func TestStage38d_BlockOfAdmin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role            string
		adminOnly, form bool
	}{
		{core.RoleOperator, true, false},
		{core.RoleOperator, false, true},
		{core.RoleAdmin, true, true},
	} {
		e := actionEnv(t, tc.role)
		e.core.set(func(f *fakeCore) {
			c := f.cards[dnBlocked]
			b := *c.Block
			b.AdminOnly = tc.adminOnly
			c.Block = &b
			f.cards[dnBlocked] = c
		})
		r := e.get(cardHref(dnBlocked))
		if got := strings.Contains(r.body, `action="`+pathUnblock+`"`); got != tc.form {
			t.Errorf("%s, set by an administrator %v: button %v, want %v", tc.role, tc.adminOnly, got, tc.form)
		}
		if got := strings.Contains(r.body, e.text("user.block.admin_set")); got == tc.form {
			t.Errorf("%s, set by an administrator %v: note %v", tc.role, tc.adminOnly, got)
		}
	}
}

// TestStage38d_LockOfAdmin: a lock an administrator set by hand has no
// button for an operator, neither in the list nor on the card, and the
// button of every lock of an account is gone with it.
func TestStage38d_LockOfAdmin(t *testing.T) {
	t.Parallel()
	auto := sampleCard().Locks[0]
	manual := core.Lock{Target: core.TargetAccount, Key: auto.Key, Until: auto.Until, Source: "panel", Scope: core.ScopeAll, AdminOnly: true}
	for _, tc := range []struct {
		name, role string
		locks      []core.Lock
		buttons    int
		all        bool
	}{
		{"operator, one of an administrator", core.RoleOperator, []core.Lock{manual}, 0, false},
		{"operator, both", core.RoleOperator, []core.Lock{auto, manual}, 1, false},
		{"operator, an automatic one", core.RoleOperator, []core.Lock{auto}, 1, false},
		{"admin, both", core.RoleAdmin, []core.Lock{auto, manual}, 2, true},
	} {
		e := actionEnv(t, tc.role)
		e.core.set(func(f *fakeCore) {
			f.locks = tc.locks
			c := f.cards[dnKoval]
			c.Locks = tc.locks
			f.cards[dnKoval] = c
		})
		list, card := e.get(pathLocks).body, e.get(cardHref(dnKoval)).body
		form := `action="` + pathUnlock + `"`
		if n := strings.Count(list, form); n != tc.buttons {
			t.Errorf("%s: %d buttons in the list, want %d", tc.name, n, tc.buttons)
		}
		want := tc.buttons
		if tc.all {
			want++
		}
		if n := strings.Count(card, form); n != want {
			t.Errorf("%s: %d buttons on the card, want %d", tc.name, n, want)
		}
		note := e.text("locks.admin_only")
		if refused := len(tc.locks) > tc.buttons; strings.Contains(list, note) != refused || strings.Contains(card, note) != refused {
			t.Errorf("%s: the pages do not say who removes the lock", tc.name)
		}
	}
}

// TestStage38d_LockAccountWithRole: the form of a lock by hand takes any
// name; an operator who enters an account with a role gets the form back
// with the reason, not a page of an error.
func TestStage38d_LockAccountWithRole(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleOperator)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) { f.lockErr = coreError(http.StatusForbidden, "forbidden") })
		form := url.Values{"target": {core.TargetAccount}, "key": {"j.smith"}, "for": {"1h0m0s"}, "reason": {"ticket 7"}}
		r := e.act(pathLock, form)
		if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="j.smith"`) || !strings.Contains(r.body, `value="ticket 7"`) {
			t.Errorf("%s: %d, or the values are lost", lang, r.Code)
		}
		e.has(r, "locks.add.admin_error")
		e.hasNot(r, "locks.add.account_error", "error.refused.title")
	}
}

// TestStage38d_CookieAfterCode is the page of scenario 479: after a 2FA code
// the browser gets the new cookie with the answer of the action, and the
// action itself already goes with it.
func TestStage38d_CookieAfterCode(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleOperator)
	e.core.set(func(f *fakeCore) { f.stale = true })
	before := e.cookies[cookieSession]
	form := url.Values{"account": {dnKoval}, "reason": {"Left the company"}, "otp": {"000000"}}
	if r := e.act(pathBlock, clone(form)); r.Code != http.StatusForbidden || e.cookies[cookieSession] != before {
		t.Fatalf("a wrong code: %d, cookie changed: %v", r.Code, e.cookies[cookieSession] != before)
	}
	form.Set("otp", testCode)
	r := e.act(pathBlock, form)
	after := e.cookies[cookieSession]
	if r.Code != http.StatusSeeOther || after == before || after == "" {
		t.Fatalf("the right code: %d, cookie changed: %v", r.Code, after != before)
	}
	if call, who := e.core.lastCall(); !strings.HasPrefix(call, "block ") || who.Session != after {
		t.Errorf("the action %q went with the former cookie", call)
	}
	if n := len(r.Header().Values("Set-Cookie")); n != 1 {
		t.Errorf("%d cookies in the answer, want 1", n)
	}
	if r := e.get(pathUsers); r.Code != http.StatusOK {
		t.Errorf("the next page: %d", r.Code)
	}
	// Another tab that kept the former cookie signs in again.
	e.cookies[cookieSession] = before
	if r := e.get(pathUsers); r.Code != http.StatusSeeOther {
		t.Errorf("the former cookie: %d", r.Code)
	}
}
