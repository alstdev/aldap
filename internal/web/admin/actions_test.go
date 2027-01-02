package admin

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// withCards adds the blocked sample account and an account with a
// connected authenticator app and a link to the cards of the fake.
func withCards(e *env) {
	e.core.set(func(f *fakeCore) {
		users := sampleUsers().Users
		blocked := users[3]
		f.cards[dnBlocked] = core.UserCard{User: blocked, Block: &sampleBlocks()[0]}
		linked := users[2]
		linked.OwnPassword = true
		f.cards[linked.DN] = core.UserCard{User: linked, PasswordRemovable: true}
		byLink := users[3]
		byLink.Account, byLink.DN, byLink.TOTP = "k.doe", dnAppLinked, false
		byLink.TOTPLink = &core.LinkInfo{Purpose: core.LinkTOTP, By: testUser, Created: testNow, Expires: testNow.Add(30 * time.Minute)}
		f.cards[dnAppLinked] = core.UserCard{User: byLink, TOTPByLink: true}
	})
}

// dnLinked is the sample account with a valid password link, dnAppLinked
// the one with a link for connecting 2FA.
const (
	dnLinked    = "CN=m.bondar,OU=Office,DC=example,DC=org"
	dnAppLinked = "CN=k.doe,OU=Office,DC=example,DC=org"
)

// actionForms lists every form of the panel with values the panel
// accepts, the call of the core it leads to and the lowest role.
var actionForms = []struct {
	path string
	form url.Values
	call string
	role string
}{
	{pathBlock, url.Values{"account": {dnKoval}, "reason": {"Left the company"}}, "block ", core.RoleOperator},
	{pathUnblock, url.Values{"account": {dnBlocked}}, "unblock ", core.RoleOperator},
	{pathUserLink, url.Values{"account": {dnKoval}}, "link ", core.RoleOperator},
	{pathLinkRevoke, url.Values{"account": {dnLinked}}, "link-revoke ", core.RoleOperator},
	{pathTOTPReset, url.Values{"account": {dnBlocked}}, "totp-reset ", core.RoleOperator},
	{pathPasswordRemove, url.Values{"account": {dnLinked}}, "password-remove ", core.RoleAdmin},
	{pathTOTPLink, url.Values{"account": {dnAppLinked}}, "totp-link ", core.RoleOperator},
	{pathTOTPLinkRevoke, url.Values{"account": {dnAppLinked}}, "totp-link-revoke ", core.RoleOperator},
	{pathAppPasswordRevoke, url.Values{"account": {dnKoval}, "profile": {"chat"}}, "app-password-revoke ", core.RoleOperator},
	{pathRequireChange, url.Values{"account": {dnKoval}, "kind": {core.AgeKindMain}}, "require-change ", core.RoleOperator},
	{pathUnlock, url.Values{"target": {core.TargetAccount}, "key": {"o.koval"}}, "unlock ", core.RoleOperator},
	{pathSync, url.Values{"app": {"chat"}, "id": {"h1"}, "decision": {core.DecisionApprove}}, "decide ", core.RoleAdmin},
	{pathHeld, url.Values{"as": {core.NameSame}, "names": {"k-new:k-old"}}, "names ", core.RoleAdmin},
	{pathTransition, url.Values{"app": {"chat"}, "until": {"2027-02-01"}}, "transition ", core.RoleAdmin},
	{pathAdminLink, url.Values{"account": {"m.bondar"}}, "admin-link ", core.RoleAdmin},
	{pathAdminLost, url.Values{"account": {"k-waits"}}, "confirm lost ", core.RoleAdmin},
	{pathCheck, url.Values{}, "check-upstreams", core.RoleAdmin},
	{pathLock, url.Values{"target": {core.TargetIP}, "key": {"198.51.100.7"}, "for": {"1h0m0s"}, "reason": {"ticket 42"}}, "lock ", core.RoleOperator},
	{pathApprovalCancel, url.Values{"id": {sampleRequest}}, "approval-cancel ", core.RoleOperator},
	{pathLockdown, url.Values{"state": {"on"}}, "lockdown ", core.RoleAdmin},
	{pathLearn, url.Values{"for": {"72h0m0s"}}, "learn ", core.RoleAdmin},
	{pathSyncNow, url.Values{"app": {"chat"}}, "sync ", core.RoleOperator},
	{pathSettings, settingsValues(), "settings-put", core.RoleAdmin},
	{pathBreachedUpdate, url.Values{}, "breached-update", core.RoleAdmin},
	{pathAppTest, url.Values{"app": {"wiki"}, "filter": {"(uid=j.smith)"}}, "app-test ", core.RoleAdmin},
	{pathAdminLinkRevoke, url.Values{"account": {"m.bondar"}}, "admin-link-revoke ", core.RoleAdmin},
	{pathReload, url.Values{}, "reload", core.RoleAdmin},
	{pathBackupNow, url.Values{}, "backup-now", core.RoleAdmin},
	{pathRecordState, url.Values{"app": {"wiki"}, "state": {"on"}}, "record wiki", core.RoleAdmin},
	{pathRecordFile, url.Values{"app": {"wiki"}, "index": {"0"}}, "recording-file ", core.RoleAdmin},
	{pathRecordReplay, url.Values{"app": {"wiki"}, "index": {"0"}}, "replay ", core.RoleAdmin},
	{pathDiagnostics, url.Values{}, "diagnostics", core.RoleAdmin},
}

// settingsValues is the settings form with the sample values unchanged.
func settingsValues() url.Values {
	return url.Values{"min_length": {"15"}, "max_length": {"128"}, "history": {"5"}, "deny_username": {"1"}, "link_minutes": {"30"},
		"generator_kind": {"words"}, "generator_words": {"5"}, "generator_length": {"20"}, "org_name": {"Example Org"}, "support_contacts": {"help@example.org"},
		"breached_urls": {sampleShownLinks[0] + "\r\n" + sampleShownLinks[1]}, "breached_refresh": {"168"}, "breached_max_entries": {"0"},
		"page_style": {"plain"}, "page_color": {"blue"}, "page_background": {"soft"}, "password_name": {"work"}, "username_hint": {"support"}}
}

func clone(form url.Values) url.Values {
	out := url.Values{}
	for k, v := range form {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// actionEnv is a signed-in panel with something for every form to act on.
func actionEnv(t *testing.T, role string) *env {
	t.Helper()
	e := newEnv(t)
	e.core.role = role
	withCards(e)
	e.core.held["chat"] = core.HeldSnapshot{Profile: "chat", ID: "h1", Before: 1248, After: 936, Lost: 312, Percent: 25}
	// The copy of chat is kept and updated: the page of applications
	// offers to update it now.
	e.core.apps[0].Cache = "replica"
	// The scheduled copies are on: the overview offers a copy now.
	e.core.overview.Store.Backup = &core.StoreBackup{Every: "24h0m0s", Keep: 7, Last: ptr(day(12, 10, 3, 0))}
	withBreached(e)
	e.core.approvals = sampleApprovals()
	e.core.lostAdmins = []core.LostAdmin{{Account: "p.waits", Key: "k-waits", Role: core.RoleAdmin, Waiting: true, Since: day(12, 10, 3, 0)}}
	e.signIn()
	return e
}

// TestActions_RequireSessionAndToken: no form acts without a session,
// without the token of the session in its hidden field, or with a GET
// request (SPEC §20.3).
func TestActions_RequireSessionAndToken(t *testing.T) {
	for _, a := range actionForms {
		t.Run(a.path, func(t *testing.T) {
			// No session: the sign-in page, and the core is not asked.
			e := newEnv(t)
			withCards(e)
			r := e.act(a.path, clone(a.form))
			if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn || e.core.called("") != 0 {
				t.Errorf("%s without a session: %d %q, %d calls", a.path, r.Code, r.Header().Get("Location"), e.core.called(""))
			}

			e = actionEnv(t, core.RoleAdmin)
			before := e.core.called("")
			for name, token := range map[string][]string{
				"no token": nil, "empty token": {""}, "token of another session": {"b3RoZXItdG9rZW4tZm9yLXRlc3RzLTAxMjM0NTY3ODlhYmNkZWY"},
				"token of the forms before sign-in": {e.cookies[cookieForm]},
			} {
				form := clone(a.form)
				form["csrf"] = token
				if token == nil {
					// env.act would fill the field in.
					r = e.do(http.MethodPost, a.path, form)
				} else {
					r = e.act(a.path, form)
				}
				if r.Code != http.StatusForbidden {
					t.Errorf("%s with %s: %d", a.path, name, r.Code)
				}
				e.has(r, "error.refused.title")
			}
			if n := e.core.called(""); n != before {
				t.Errorf("%s: %d calls of the core for forms without the token", a.path, n-before)
			}
			if n := e.core.called(a.call); n != 0 {
				t.Errorf("%s: the action ran without the token", a.path)
			}

			// The action needs a POST request.
			if a.path != pathSync && a.path != pathSettings && a.path != pathHeld { // these have a page
				if r := e.get(a.path + "?" + a.form.Encode()); r.Code != http.StatusMethodNotAllowed && r.Code != http.StatusNotFound {
					t.Errorf("GET %s: %d", a.path, r.Code)
				}
			}
			e.get(pathSync + "?" + a.form.Encode())
			e.get(pathSettings + "?" + a.form.Encode())
			if n := e.core.called(a.call); n != 0 {
				t.Errorf("%s: a GET request ran the action", a.path)
			}
		})
	}
}

// TestActions_Roles: a form acts for the role SPEC §21.1 names and for
// the roles above it; below it the core refuses and the page says so.
func TestActions_Roles(t *testing.T) {
	rank := map[string]int{core.RoleViewer: 1, core.RoleOperator: 2, core.RoleAdmin: 3}
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		for _, a := range actionForms {
			t.Run(role+" "+a.path, func(t *testing.T) {
				e := actionEnv(t, role)
				r := e.act(a.path, clone(a.form))
				allowed := rank[role] >= rank[a.role]
				switch {
				case allowed && r.Code != http.StatusSeeOther && r.Code != http.StatusOK:
					t.Errorf("%s as %s: %d\n%s", a.path, role, r.Code, e.logs.String())
				case allowed && e.core.called(a.call) != 1:
					t.Errorf("%s as %s: the core was not asked once", a.path, role)
				case !allowed && r.Code != http.StatusForbidden:
					t.Errorf("%s as %s: %d", a.path, role, r.Code)
				case !allowed && e.core.called(a.call) != 0:
					t.Errorf("%s as %s: the action ran", a.path, role)
				}
				if !allowed && strings.Contains(r.body, testLinkCode) {
					t.Errorf("%s as %s: the answer has the code of a link", a.path, role)
				}
			})
		}
	}
}

// offered reports which forms a page offers.
func offered(body string) map[string]bool {
	out := map[string]bool{}
	for _, a := range actionForms {
		if strings.Contains(body, `action="`+a.path+`"`) {
			out[a.path] = true
		}
	}
	return out
}

// TestActions_Offered: a page offers only the forms the role may use
// (SPEC §21.1).
func TestActions_Offered(t *testing.T) {
	t.Parallel()
	pages := []string{cardHref(dnKoval), cardHref(dnKoval) + "&open=block", cardHref(dnBlocked), cardHref(dnBlocked) + "&open=app", cardHref(dnLinked),
		pathUsers, pathLocks, pathHome}
	// The pages about the server are for the role admin (SPEC §42.1).
	server := []string{pathApps, appHref("chat"), appHref("wiki"), pathTechLogins, pathAdmins, pathSettings, pathSync + "?app=chat"}
	want := map[string][]string{
		core.RoleViewer:   nil,
		core.RoleOperator: {pathBlock, pathUnblock, pathUserLink, pathLinkRevoke, pathTOTPReset, pathUnlock, pathLock, pathSyncNow, pathApprovalCancel},
		core.RoleAdmin: {pathBlock, pathUnblock, pathUserLink, pathLinkRevoke, pathTOTPReset, pathUnlock, pathSync, pathTransition, pathAdminLink, pathSettings, pathCheck,
			pathLock, pathLockdown, pathLearn, pathSyncNow, pathAppTest, pathBreachedUpdate, pathAdminLinkRevoke, pathAdminLost, pathReload, pathBackupNow, pathApprovalCancel},
	}
	for role, forms := range want {
		e := actionEnv(t, role)
		got, opens := map[string]bool{}, slices.Clone(pages)
		if role != core.RoleAdmin {
			for _, pg := range server {
				r := e.get(pg)
				if r.Code != http.StatusForbidden || len(offered(r.body)) != 0 {
					t.Errorf("%s as %s: %d", pg, role, r.Code)
				}
				e.has(r, "error.role.title", "error.role.page")
			}
		} else {
			opens = append(opens, server...)
		}
		for _, pg := range opens {
			r := e.get(pg)
			if r.Code != http.StatusOK {
				t.Fatalf("%s as %s: %d", pg, role, r.Code)
			}
			webtest.CheckNoInline(t, role+" "+pg, r.body)
			for path := range offered(r.body) {
				got[path] = true
			}
			if role == core.RoleViewer {
				e.hasNot(r, "user.block.open", "user.unblock", "user.unlock", "user.link.create", "user.link.cancel", "user.app.disconnect",
					"locks.remove", "apps.date.save", "apps.test.title", "admins.link.create", "admins.link.note", "settings.save", "sync.approve", "sync.decide.title",
					"locks.add.title", "locks.mode.turn_on", "locks.mode.turn_off", "locks.learn.submit", "apps.copy.sync")
				if strings.Contains(r.body, "#lh-h") {
					t.Errorf("%s as viewer: the page offers to lock a suspect", pg)
				}
				if strings.Contains(r.body, `type="date"`) || strings.Contains(r.body, `type="number"`) {
					t.Errorf("%s as viewer: the page has a field", pg)
				}
			}
		}
		if len(got) != len(forms) {
			t.Errorf("%s: forms %v, want %v", role, got, forms)
		}
		for _, path := range forms {
			if !got[path] {
				t.Errorf("%s: no page offers %s", role, path)
			}
		}
	}
	// The overview leads an administrator to the held update.
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.overview.Replicas[0].Held = true })
	if r := e.get(pathHome); !strings.Contains(r.body, `href="/sync?app=chat"`) {
		t.Error("the overview does not lead to the held update")
	}
}

// TestActions_Done: every action asks the core with the values of its
// form, leads back to its page and says there what was done.
func TestActions_Done(t *testing.T) {
	until, _ := endOfDay("2026-12-31")
	transition, _ := endOfDay("2027-02-01")
	today, _ := endOfDay("2026-12-10")
	cases := []struct {
		name   string
		path   string
		form   url.Values
		call   string
		target string
		notice string
	}{
		{"block for good", pathBlock, url.Values{"account": {dnKoval}, "reason": {"  Left the company  "}, "until": {""}},
			"block " + dnKoval + " | Left the company | -", cardHref(dnKoval) + "&notice=blocked", "done.blocked"},
		{"block until a day", pathBlock, url.Values{"account": {dnKoval}, "reason": {"On leave"}, "until": {"2026-12-31"}},
			"block " + dnKoval + " | On leave | " + untilText(&until), cardHref(dnKoval) + "&notice=blocked", "done.blocked"},
		{"block until today", pathBlock, url.Values{"account": {dnKoval}, "reason": {"Until the evening"}, "until": {"2026-12-10"}},
			"block " + dnKoval + " | Until the evening | " + untilText(&today), cardHref(dnKoval) + "&notice=blocked", "done.blocked"},
		{"unblock", pathUnblock, url.Values{"account": {dnBlocked}}, "unblock " + dnBlocked, cardHref(dnBlocked) + "&notice=unblocked", "done.unblocked"},
		{"cancel a link", pathLinkRevoke, url.Values{"account": {dnLinked}}, "link-revoke " + dnLinked, cardHref(dnLinked) + "&notice=link-canceled", "done.link_canceled"},
		{"disconnect the app", pathTOTPReset, url.Values{"account": {dnBlocked}}, "totp-reset " + dnBlocked, cardHref(dnBlocked) + "&notice=app-disconnected", "done.app_disconnected"},
		{"remove the password", pathPasswordRemove, url.Values{"account": {dnLinked}}, "password-remove " + dnLinked, cardHref(dnLinked) + "&notice=password-removed", "done.password_removed"},
		{"unlock on the list", pathUnlock, url.Values{"target": {core.TargetIP}, "key": {"203.0.113.24"}}, "unlock ip 203.0.113.24", "/locks?notice=unlocked", "done.unlocked"},
		{"unlock on a card", pathUnlock, url.Values{"account": {dnKoval}, "target": {core.TargetAccount}, "key": {"o.koval"}},
			"unlock account o.koval", cardHref(dnKoval) + "&notice=unlocked", "done.unlocked"},
		{"unlock in an application", pathUnlock, url.Values{"account": {dnKoval}, "target": {core.TargetAccount}, "key": {"o.koval"}, "scope": {core.ScopeApp}, "profile": {"chat"}},
			"unlock account o.koval app chat", cardHref(dnKoval) + "&notice=unlocked", "done.unlocked"},
		{"approve", pathSync, url.Values{"app": {"chat"}, "id": {"h1"}, "decision": {"approve"}}, "decide chat approve h1", "/?notice=approved", "done.approved"},
		{"reject", pathSync, url.Values{"app": {"chat"}, "id": {"h1"}, "decision": {"reject"}}, "decide chat reject h1", "/?notice=rejected", "done.rejected"},
		{"transition", pathTransition, url.Values{"app": {"chat"}, "until": {"2027-02-01"}}, "transition chat " + untilText(&transition), appHref("chat") + "&notice=transition", "done.transition"},
		{"transition back", pathTransition, url.Values{"app": {"chat"}, "until": {"2027-02-01"}, "reset": {"1"}}, "transition chat -", appHref("chat") + "&notice=transition", "done.transition"},
		{"settings", pathSettings, settingsValues(), "settings-put", "/settings?notice=saved", "done.saved"},
		{"cancel an admin panel link", pathAdminLinkRevoke, url.Values{"account": {"m.bondar"}}, "admin-link-revoke m.bondar", "/admins?notice=admin-link-canceled", "done.admin_link_canceled"},
		{"confirm a lost role", pathAdminLost, url.Values{"account": {"k-waits"}}, "confirm lost [k-waits]", "/admins?notice=role-lost", "done.role_lost"},
		{"a lost role confirmed already", pathAdminLost, url.Values{"account": {"k-gone"}}, "confirm lost [k-gone]", "/admins?notice=changed", "done.changed"},
		{"reload", pathReload, url.Values{}, "reload", "/settings?notice=reloaded", "done.reloaded"},
		{"copy now", pathBackupNow, url.Values{}, "backup-now", "/?notice=backup-made", "done.backup_made"},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			t.Run(lang+" "+tc.name, func(t *testing.T) {
				e := actionEnv(t, core.RoleAdmin)
				e.lang = langHeader[lang]
				r := e.act(tc.path, clone(tc.form))
				if r.Code != http.StatusSeeOther || r.Header().Get("Location") != tc.target {
					t.Errorf("%s: %d %q\n%s", tc.name, r.Code, r.Header().Get("Location"), e.logs.String())
					return
				}
				if e.core.called(tc.call) != 1 {
					t.Errorf("%s: the core was not asked %q; calls: %v", tc.name, tc.call, e.core.calls)
				}
				if _, who := e.core.lastCall(); who.Session != testSession || who.CSRF != testCSRF || who.Addr.String() != "203.0.113.7" {
					t.Errorf("%s: the caller is %+v", tc.name, who)
				}
				r = e.get(tc.target)
				if r.Code != http.StatusOK {
					t.Errorf("%s: the page after it: %d", tc.name, r.Code)
				}
				e.has(r, tc.notice)
				if !strings.Contains(r.body, `<div class="alert alert-ok" role="status">`) {
					t.Errorf("%s: the message is not a status", tc.name)
				}
				webtest.CheckNoInline(t, lang+" "+tc.name, r.body)
			})
		}
	}
}

// TestActions_NoticeIsFromTheList: the address of a page cannot put a
// text on it.
func TestActions_NoticeIsFromTheList(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	for _, target := range []string{"/locks?notice=%3Cb%3Ehello", "/locks?notice=done.blocked", "/locks?notice=", "/locks?notice=Blocked"} {
		r := e.get(target)
		if r.Code != http.StatusOK || strings.Contains(r.body, "alert-ok") || strings.Contains(r.body, "<b>hello") {
			t.Errorf("%s: %d, or a message is shown", target, r.Code)
		}
	}
	if r := e.get("/locks?notice=unlocked"); !strings.Contains(r.body, "alert-ok") {
		t.Error("a message of the list is not shown")
	}
}

// TestBlock_Form: the card opens the block form on request, and the
// form is checked before the core is asked.
func TestBlock_Form(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleOperator)
	r := e.get(cardHref(dnKoval))
	if strings.Contains(r.body, `action="/users/block"`) || !strings.Contains(r.body, "&amp;open=block") {
		t.Error("the closed card shows the block form or does not lead to it")
	}
	r = e.get(cardHref(dnKoval) + "&open=block")
	for _, want := range []string{`action="/users/block"`, `name="reason"`, `maxlength="512"`, `name="until" type="date" min="2026-12-10"`,
		`name="account" value="` + dnKoval + `"`, `name="csrf" value="` + testCSRF + `"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the block form lacks %s", want)
		}
	}
	e.has(r, "user.block.reason", "user.block.reason_hint", "user.block.until_label", "user.block.until_hint", "user.block.submit", "action.cancel")
	if r := e.get(cardHref(dnKoval) + "&open=else"); r.Code != http.StatusNotFound {
		t.Errorf("an unknown part of the card: %d", r.Code)
	}

	long := strings.Repeat("x", 513)
	cases := []struct {
		name          string
		reason, until string
		errors        []string
		clean         []string
	}{
		{"no reason", "", "", []string{"user.block.reason_error"}, []string{"user.block.until_error"}},
		{"spaces", "   ", "", []string{"user.block.reason_error"}, nil},
		{"long reason", long, "", []string{"user.block.reason_error"}, nil},
		{"yesterday", "On leave", "2026-12-09", []string{"user.block.until_error"}, []string{"user.block.reason_error"}},
		{"not a date", "On leave", "tomorrow", []string{"user.block.until_error"}, nil},
		{"both", "", "2020-01-01", []string{"user.block.reason_error", "user.block.until_error"}, nil},
	}
	for _, tc := range cases {
		r := e.act(pathBlock, url.Values{"account": {dnKoval}, "reason": {tc.reason}, "until": {tc.until}})
		if r.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d", tc.name, r.Code)
		}
		e.has(r, tc.errors...)
		e.hasNot(r, tc.clean...)
		if !strings.Contains(r.body, `action="/users/block"`) || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: the form is not shown again with the field marked", tc.name)
		}
		if tc.reason == "On leave" && !strings.Contains(r.body, `value="On leave"`) {
			t.Errorf("%s: the reason is lost", tc.name)
		}
	}
	if n := e.core.called("block "); n != 0 {
		t.Errorf("the core was asked %d times with values the form refuses", n)
	}

	// A value the core refuses shows the form again as well.
	e.core.failWith("block", coreError(http.StatusBadRequest, "bad_request"))
	r = e.act(pathBlock, url.Values{"account": {dnKoval}, "reason": {"On leave"}})
	if r.Code != http.StatusUnprocessableEntity || !strings.Contains(r.body, `value="On leave"`) {
		t.Errorf("a refusal of the core: %d", r.Code)
	}
	e.has(r, "user.block.reason_error")

	// A form without an account, or with a name too long, is not a form of the panel.
	for _, account := range []string{"", strings.Repeat("a", maxAccountLen+1)} {
		if r := e.act(pathBlock, url.Values{"account": {account}, "reason": {"x"}}); r.Code != http.StatusBadRequest {
			t.Errorf("account of %d characters: %d", len(account), r.Code)
		}
	}
}

// TestActions_BadForms: a form with values the panel never writes is
// refused before the core is asked.
func TestActions_BadForms(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	cases := []struct {
		path string
		form url.Values
	}{
		{pathUnblock, url.Values{}},
		{pathUserLink, url.Values{"account": {""}}},
		{pathLinkRevoke, url.Values{}},
		{pathTOTPReset, url.Values{}},
		{pathAdminLink, url.Values{}},
		{pathAdminLost, url.Values{}},
		{pathUnlock, url.Values{"target": {"user"}, "key": {"o.koval"}}},
		{pathUnlock, url.Values{"target": {core.TargetAccount}}},
		{pathUnlock, url.Values{"target": {core.TargetIP}, "key": {strings.Repeat("1", maxAccountLen+1)}}},
		{pathSync, url.Values{"app": {"chat"}, "id": {"h1"}, "decision": {"maybe"}}},
		{pathSync, url.Values{"app": {"chat"}, "decision": {"approve"}}},
		{pathSync, url.Values{"id": {"h1"}, "decision": {"approve"}}},
		{pathSync, url.Values{"app": {"chat"}, "id": {strings.Repeat("h", 129)}, "decision": {"approve"}}},
		{pathTransition, url.Values{"until": {"2027-02-01"}}},
	}
	for _, tc := range cases {
		if r := e.act(tc.path, tc.form); r.Code != http.StatusBadRequest {
			t.Errorf("%s %v: %d", tc.path, tc.form, r.Code)
		}
	}
	for _, a := range actionForms {
		if n := e.core.called(a.call); n != 0 {
			t.Errorf("%s: the core was asked %d times", a.path, n)
		}
	}
}

// TestActions_StateChanged: an action that is done already, or whose
// object is gone, changes nothing and the page says what is true now
// (a double click, two tabs, two administrators).
func TestActions_StateChanged(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	form := url.Values{"account": {dnKoval}, "reason": {"Left the company"}}
	if r := e.act(pathBlock, clone(form)); r.Header().Get("Location") != cardHref(dnKoval)+"&notice=blocked" {
		t.Fatalf("the first form: %d %q", r.Code, r.Header().Get("Location"))
	}
	r := e.act(pathBlock, clone(form))
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != cardHref(dnKoval)+"&notice=changed" {
		t.Fatalf("the second form: %d %q", r.Code, r.Header().Get("Location"))
	}
	r = e.get(r.Header().Get("Location"))
	e.has(r, "done.changed", "user.here.blocked", "user.unblock")
	e.hasNot(r, "done.blocked")

	for _, tc := range []struct {
		path   string
		form   url.Values
		target string
	}{
		{pathUnblock, url.Values{"account": {dnLinked}}, cardHref(dnLinked) + "&notice=changed"},
		{pathLinkRevoke, url.Values{"account": {dnBlocked}}, cardHref(dnBlocked) + "&notice=changed"},
		{pathTOTPReset, url.Values{"account": {dnLinked}}, cardHref(dnLinked) + "&notice=changed"},
		{pathUnlock, url.Values{"target": {core.TargetIP}, "key": {"192.0.2.99"}}, "/locks?notice=changed"},
		{pathSync, url.Values{"app": {"chat"}, "id": {"older"}, "decision": {"approve"}}, "/?notice=changed"},
		{pathSync, url.Values{"app": {"wiki"}, "id": {"h1"}, "decision": {"reject"}}, "/?notice=changed"},
		{pathTransition, url.Values{"app": {"gone"}, "until": {"2027-02-01"}}, "/apps?notice=changed"},
		{pathUserLink, url.Values{"account": {"CN=gone,DC=example,DC=org"}}, cardHref("CN=gone,DC=example,DC=org") + "&notice=changed"},
	} {
		r := e.act(tc.path, tc.form)
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != tc.target {
			t.Errorf("%s %v: %d %q", tc.path, tc.form, r.Code, r.Header().Get("Location"))
		}
	}
	if _, held := e.core.held["chat"]; !held {
		t.Error("a decision about another snapshot was applied")
	}

	// The held update is decided already: its page leads to the overview.
	e.core.set(func(f *fakeCore) { delete(f.held, "chat") })
	if r := e.get(pathSync + "?app=chat"); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/?notice=changed" {
		t.Errorf("the page of a decided update: %d %q", r.Code, r.Header().Get("Location"))
	}

	// Without a storage nothing is blocked, and the page says why.
	e.core.set(func(f *fakeCore) { f.noStore = true })
	r = e.act(pathBlock, url.Values{"account": {dnLinked}, "reason": {"Left the company"}})
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != cardHref(dnLinked)+"&notice=no-storage" {
		t.Fatalf("without a storage: %d %q", r.Code, r.Header().Get("Location"))
	}
	e.has(e.get(r.Header().Get("Location")), "done.no_storage")
}

// TestActions_CoreDown: a core that does not answer, a locked storage
// and an ended session are answered as on every page.
func TestActions_CoreDown(t *testing.T) {
	t.Parallel()
	for _, a := range actionForms {
		name, _, _ := strings.Cut(a.call, " ")
		e := actionEnv(t, core.RoleAdmin)
		e.core.failWith(name, coreError(http.StatusServiceUnavailable, "unavailable"))
		if r := e.act(a.path, clone(a.form)); r.Code != http.StatusServiceUnavailable {
			t.Errorf("%s with the core down: %d", a.path, r.Code)
		}
		e.core.failWith(name, coreError(http.StatusUnauthorized, "session_required"))
		r := e.act(a.path, clone(a.form))
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/sign-in?notice=ended" || e.cookies[cookieSession] != "" {
			t.Errorf("%s with an ended session: %d %q", a.path, r.Code, r.Header().Get("Location"))
		}
	}
}

// stepUpFields returns the hidden fields of the page that asks for a
// 2FA code, without the token.
func stepUpFields(t *testing.T, body string) url.Values {
	t.Helper()
	_, form, ok := strings.Cut(body, `<form class="card-form form-narrow"`)
	if !ok {
		t.Fatalf("no form on the page:\n%s", body)
	}
	form, _, _ = strings.Cut(form, "</form>")
	out := url.Values{}
	for _, part := range strings.Split(form, `<input type="hidden" name="`)[1:] {
		name, rest, _ := strings.Cut(part, `" value="`)
		value, _, _ := strings.Cut(rest, `"`)
		out.Add(name, strings.NewReplacer("&#43;", "+", "&#34;", `"`, "&amp;", "&", "&lt;", "<", "&gt;", ">", "&#39;", "'").Replace(value))
	}
	return out
}

// TestStepUp_Flow: a sensitive action whose 2FA check is too old asks
// for a code, keeps the values of the form and runs after the code is
// accepted (SPEC §21.1).
func TestStepUp_Flow(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) { f.stale = true })
		reason := `Left <the> "company" & more`
		r := e.act(pathBlock, url.Values{"account": {dnKoval}, "reason": {reason}, "until": {"2026-12-31"}})
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" step-up", r.body)
		e.has(r, "stepup.title", "stepup.lead", "signin.otp.label", "signin.otp.hint", "stepup.confirm", "action.cancel")
		e.hasNot(r, "stepup.refused")
		for _, want := range []string{`method="post" action="/users/block"`, `name="otp"`, `autocomplete="one-time-code"`, `href="/users/card?account=`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %s", lang, want)
			}
		}
		fields := stepUpFields(t, r.body)
		if fields.Get("csrf") != testCSRF || fields.Get("account") != dnKoval || fields.Get("reason") != reason || fields.Get("until") != "2026-12-31" || len(fields) != 4 {
			t.Fatalf("%s: the fields of the form: %v", lang, fields)
		}
		if e.core.called("block ") != 0 || e.core.called("stale block ") != 1 || e.core.called("step-up") != 0 {
			t.Fatalf("%s: calls %v", lang, e.core.calls)
		}

		// A value that is not six digits is not sent to the core, where a
		// wrong code counts as a failed sign-in.
		for _, code := range []string{"", "12345", "1234567", "12ab56", "１２３４５６"} {
			fields.Set("otp", code)
			r = e.act(pathBlock, clone(fields))
			if r.Code != http.StatusForbidden {
				t.Errorf("%s: code %q: %d", lang, code, r.Code)
			}
			e.has(r, "stepup.refused")
		}
		if e.core.called("step-up") != 0 {
			t.Errorf("%s: a malformed code reached the core", lang)
		}
		// A wrong code: the page again, with the values and without the code.
		fields.Set("otp", "000000")
		r = e.act(pathBlock, clone(fields))
		if r.Code != http.StatusForbidden || strings.Contains(r.body, "000000") || !strings.Contains(r.body, `aria-invalid="true"`) {
			t.Errorf("%s: a wrong code: %d", lang, r.Code)
		}
		e.has(r, "stepup.refused")
		again := stepUpFields(t, r.body)
		if again.Get("reason") != reason || again.Get("otp") != "" || len(again) != 4 {
			t.Errorf("%s: the fields after a wrong code: %v", lang, again)
		}
		if e.core.called("step-up") != 1 || e.core.called("block ") != 0 {
			t.Errorf("%s: calls %v", lang, e.core.calls)
		}

		// The right code: the code is checked, then the action runs once.
		fields.Set("otp", " "+testCode+" ")
		r = e.act(pathBlock, clone(fields))
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != cardHref(dnKoval)+"&notice=blocked" {
			t.Fatalf("%s: the right code: %d %q", lang, r.Code, r.Header().Get("Location"))
		}
		until, _ := endOfDay("2026-12-31")
		if e.core.called("block "+dnKoval+" | "+reason+" | "+untilText(&until)) != 1 || e.core.called("step-up") != 2 {
			t.Errorf("%s: calls %v", lang, e.core.calls)
		}
		// The next sensitive action needs no code.
		if r := e.act(pathUnblock, url.Values{"account": {dnKoval}}); r.Code != http.StatusSeeOther || e.core.called("step-up") != 2 {
			t.Errorf("%s: the next action: %d", lang, r.Code)
		}
	}
}

// TestStepUp_EveryAction: every sensitive form leads to the page of the
// code, and the code is never one of the values it carries on.
func TestStepUp_EveryAction(t *testing.T) {
	t.Parallel()
	for _, a := range actionForms {
		e := actionEnv(t, core.RoleAdmin)
		e.core.set(func(f *fakeCore) { f.stale = true })
		r := e.act(a.path, clone(a.form))
		if a.path == pathUnlock || a.path == pathCheck || a.path == pathSyncNow || a.path == pathAppTest || a.path == pathBreachedUpdate ||
			a.path == pathRecordState || a.path == pathRecordReplay || a.path == pathApprovalCancel {
			// Removing a temporary lock, checking the directory servers
			// again, updating a directory copy, checking what an
			// application sees, downloading the lists of breached
			// passwords, starting, stopping or replaying the recording
			// of an application and canceling a request to confirm a
			// sign-in, which refuses it, are not sensitive actions; the check
			// answers with its result on the page.
			if r.Code != http.StatusSeeOther && (a.path != pathAppTest || r.Code != http.StatusOK) {
				t.Errorf("%s: %d", a.path, r.Code)
			}
			continue
		}
		if r.Code != http.StatusOK || !strings.Contains(r.body, `action="`+a.path+`"`) || !strings.Contains(r.body, `name="otp"`) {
			t.Errorf("%s: %d, or not the page of the code", a.path, r.Code)
			continue
		}
		fields := stepUpFields(t, r.body)
		want := clone(a.form)
		want.Set("csrf", testCSRF)
		if fields.Encode() != want.Encode() {
			t.Errorf("%s: the fields %v, want %v", a.path, fields, want)
		}
		fields.Set("otp", testCode)
		r = e.act(a.path, fields)
		if (r.Code != http.StatusSeeOther && r.Code != http.StatusOK) || e.core.called(a.call) != 1 {
			t.Errorf("%s after the code: %d; calls %v", a.path, r.Code, e.core.calls)
		}
		if strings.Contains(r.body, `name="otp"`) {
			t.Errorf("%s: the page of the code is shown after the code", a.path)
		}
	}
	// The core limits the checks of codes: the page says the service is busy.
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.stale = true })
	e.core.failWith("step-up", coreError(http.StatusTooManyRequests, "busy"))
	r := e.act(pathUnblock, url.Values{"account": {dnBlocked}, "otp": {testCode}})
	if r.Code == http.StatusOK || r.Code == http.StatusSeeOther || e.core.called("unblock ") != 0 {
		t.Errorf("a limited check of the code: %d; calls %v", r.Code, e.core.calls)
	}
}

// TestLink_ShownOnce: the code of a created link is in the answer of the
// form only (SPEC §21.3).
func TestLink_ShownOnce(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleOperator)
		e.lang = langHeader[lang]
		r := e.act(pathUserLink, url.Values{"account": {dnKoval}})
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" link", r.body)
		if strings.Count(r.body, testLinkCode) != 1 || !strings.Contains(r.body, `<span class="created-code" id="created-code">`+testLinkCode+`</span>`) {
			t.Errorf("%s: the code is not shown once", lang)
		}
		if cc := r.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
			t.Errorf("%s: Cache-Control %q", lang, cc)
		}
		for _, want := range []string{e.text("user.link.title", "name", "o.koval"), e.text("link.valid", "span", e.text30(), "time", "11:15"), e.text("user.link.hint"),
			`data-copy="created-code"`, ` hidden>` + e.text("link.copy") + `</button>`, e.text("link.done")} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the answer lacks %q", lang, want)
			}
		}
		// While the link is shown the card offers no second one.
		if strings.Contains(r.body, `action="/users/link"`) {
			t.Errorf("%s: the form is offered next to the created link", lang)
		}
		// No address shows the code again.
		for _, target := range []string{cardHref(dnKoval), pathUsers, pathHome, pathEvents} {
			if r := e.get(target); strings.Contains(r.body, testLinkCode) {
				t.Errorf("%s: %s shows the code", lang, target)
			}
		}
		// The card says that a link exists and lets cancel it.
		r = e.get(cardHref(dnKoval))
		if !strings.Contains(r.body, `action="/users/link/revoke"`) {
			t.Errorf("%s: the card does not offer to cancel the link", lang)
		}
		if strings.Contains(e.logs.String(), testLinkCode) {
			t.Errorf("%s: the log has the code of the link", lang)
		}
	}

	// The link of an administrator.
	e := actionEnv(t, core.RoleAdmin)
	r := e.act(pathAdminLink, url.Values{"account": {"m.bondar"}})
	if r.Code != http.StatusOK || strings.Count(r.body, testLinkCode) != 1 || e.core.called("admin-link m.bondar") != 1 {
		t.Fatalf("the link of an administrator: %d", r.Code)
	}
	for _, want := range []string{e.text("admins.link.title", "name", "m.bondar"), e.text("link.url.hint"), `href="/admins"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the answer lacks %q", want)
		}
	}
	if r := e.get(pathAdmins); strings.Contains(r.body, testLinkCode) {
		t.Error("the page of administrators shows the code again")
	}
	e.has(e.get(pathAdmins), "admins.link.create", "admins.link.note")
}

// text30 is the lifetime of the links of the fake as a page writes it.
func (e *env) text30() string {
	e.t.Helper()
	if strings.HasPrefix(e.lang, "uk") {
		return "30 хвилин"
	}
	return "30 minutes"
}

// TestActions_Proxy: without own passwords the forms about passwords and
// the authenticator app of a user do not exist (SPEC §21.3; scenario 97).
func TestActions_Proxy(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.mode = core.ModeProxy
	withCards(e)
	// No application of this proxy asks for a 2FA code.
	delete(e.core.cards, dnAppLinked)
	for dn, c := range e.core.cards {
		c.TOTP = false
		e.core.cards[dn] = c
	}
	e.signIn()
	for _, pg := range []string{cardHref(dnKoval), cardHref(dnBlocked) + "&open=app", cardHref(dnLinked), pathApps, appHref("chat")} {
		r := e.get(pg)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", pg, r.Code)
		}
		got := offered(r.body)
		for _, path := range []string{pathUserLink, pathLinkRevoke, pathTOTPReset, pathTOTPLink, pathTOTPLinkRevoke, pathTransition} {
			if got[path] {
				t.Errorf("%s offers %s", pg, path)
			}
		}
		e.hasNot(r, "user.link.create", "user.link.text", "user.app.title", "user.app.disconnect", "apps.date.title")
	}
	for _, a := range actionForms {
		switch a.path {
		case pathUserLink, pathLinkRevoke, pathTransition, pathAppPasswordRevoke, pathRequireChange:
			if r := e.act(a.path, clone(a.form)); r.Code != http.StatusNotFound || e.core.called(a.call) != 0 {
				t.Errorf("%s: %d", a.path, r.Code)
			}
		case pathTOTPReset, pathTOTPLink, pathTOTPLinkRevoke:
			// Whether an account signs in with a code only the core knows,
			// and it refuses here.
			if r := e.act(a.path, clone(a.form)); r.Code != http.StatusSeeOther || !strings.HasSuffix(r.Header().Get("Location"), "notice=no-storage") {
				t.Errorf("%s: %d %q", a.path, r.Code, r.Header().Get("Location"))
			}
		}
	}
	// Blocking and unlocking work as with own passwords.
	if r := e.act(pathBlock, url.Values{"account": {dnKoval}, "reason": {"Left the company"}}); r.Code != http.StatusSeeOther || e.core.called("block ") != 1 {
		t.Errorf("block: %d", r.Code)
	}
	if r := e.act(pathUnlock, url.Values{"target": {core.TargetAccount}, "key": {"o.koval"}}); r.Code != http.StatusSeeOther || e.core.called("unlock ") != 1 {
		t.Errorf("unlock: %d", r.Code)
	}
}

// TestAppLink_Card: the card of an account that signs in with the password
// of the directory and a 2FA code offers a link for connecting the app, in
// vault and in proxy mode; the code is shown once, the link is canceled,
// and an account with a role in the console has no such card (SPEC §35.4).
func TestAppLink_Card(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{core.ModeVault, core.ModeProxy} {
		for _, lang := range []string{"en", "uk"} {
			t.Run(mode+"/"+lang, func(t *testing.T) {
				t.Parallel()
				e := actionEnv(t, core.RoleOperator)
				e.lang = langHeader[lang]
				e.core.set(func(f *fakeCore) { f.mode = mode })
				r := e.get(cardHref(dnAppLinked))
				e.has(r, "user.app.title", "user.app.none", "user.app.note_link", "user.app.link.create")
				if !strings.Contains(r.body, `action="`+pathTOTPLinkRevoke+`"`) || !strings.Contains(r.body, e.text("user.app.link.valid", "time", "11:15")) {
					t.Error("the card does not show the valid link")
				}
				r = e.act(pathTOTPLinkRevoke, url.Values{"account": {dnAppLinked}})
				if r.Code != http.StatusSeeOther || e.core.called("totp-link-revoke "+dnAppLinked) != 1 {
					t.Fatalf("revoke: %d", r.Code)
				}
				if r = e.get(cardHref(dnAppLinked)); strings.Contains(r.body, `action="`+pathTOTPLinkRevoke+`"`) {
					t.Error("the canceled link is still offered")
				}
				// A second click: the link is gone already.
				if r = e.act(pathTOTPLinkRevoke, url.Values{"account": {dnAppLinked}}); r.Code != http.StatusSeeOther {
					t.Errorf("a second cancel: %d", r.Code)
				}

				r = e.act(pathTOTPLink, url.Values{"account": {dnAppLinked}})
				e.has(r, "user.app.link.hint", "link.done")
				if r.Code != http.StatusOK || strings.Count(r.body, testLinkCode) != 1 || !strings.Contains(r.body, e.text("user.app.link.title", "name", "k.doe")) {
					t.Fatalf("the created link: %d", r.Code)
				}
				if strings.Contains(r.body, `action="`+pathTOTPLink+`"`) {
					t.Error("the form is offered next to the created link")
				}
				if r = e.get(cardHref(dnAppLinked)); strings.Contains(r.body, testLinkCode) || strings.Contains(e.logs.String(), testLinkCode) {
					t.Error("the code is shown again or logged")
				}

				// Connected: nothing to create, the reset names the link.
				e.core.set(func(f *fakeCore) {
					c := f.cards[dnAppLinked]
					c.TOTP, c.TOTPLink = true, nil
					f.cards[dnAppLinked] = c
				})
				r = e.get(cardHref(dnAppLinked) + "&open=app")
				e.has(r, "user.app.warning_link")
				if strings.Contains(r.body, `action="`+pathTOTPLink+`"`) || !strings.Contains(r.body, `action="`+pathTOTPReset+`"`) {
					t.Error("the card of a connected app")
				}

				// A role in the console: the app is connected with the link of
				// the console alone.
				e.core.set(func(f *fakeCore) {
					c := f.cards[dnAppLinked]
					c.PanelRole = core.RoleViewer
					f.cards[dnAppLinked] = c
				})
				e.hasNot(e.get(cardHref(dnAppLinked)), "user.app.note_link", "user.app.link.create")
			})
		}
	}
	// A viewer sees nothing about the app of a person (SPEC §42.1).
	e := actionEnv(t, core.RoleViewer)
	r := e.get(cardHref(dnAppLinked))
	e.hasNot(r, "user.app.title", "user.app.link.create", "user.link.cancel")
	// Accounts of the other kinds are offered no such link.
	e = actionEnv(t, core.RoleAdmin)
	e.hasNot(e.get(cardHref(dnKoval)), "user.app.link.create", "user.app.note_link")
}

// TestApp_Confirm: disconnecting the authenticator app of a user is
// asked twice.
func TestApp_Confirm(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleOperator)
	r := e.get(cardHref(dnBlocked))
	if strings.Contains(r.body, `action="/users/app/disconnect"`) || !strings.Contains(r.body, "&amp;open=app") {
		t.Error("the card disconnects the app with one click, or does not offer it")
	}
	r = e.get(cardHref(dnBlocked) + "&open=app")
	if !strings.Contains(r.body, `action="/users/app/disconnect"`) {
		t.Error("the opened card has no form")
	}
	e.has(r, "user.app.confirm", "user.app.warning", "user.app.disconnect", "action.cancel")
	// An account without a connected app has nothing to disconnect.
	r = e.get(cardHref(dnKoval) + "&open=app")
	if strings.Contains(r.body, `action="/users/app/disconnect"`) {
		t.Error("the card of an account without an app offers to disconnect it")
	}
	e.hasNot(r, "user.app.disconnect", "user.app.confirm")
}

// TestSync_Page: the page of a held update shows the numbers and the
// accounts (SPEC §17.3).
func TestSync_Page(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			h := f.held["chat"]
			h.Changes = []core.HeldChange{{Account: "o.koval", DN: dnKoval, Change: "removed"}, {Account: "s.lee", DN: "CN=s.lee,OU=Office,DC=example,DC=org", Change: "disabled"},
				{Account: "<b>x</b>", Change: "something new"}}
			f.held["chat"] = h
		})
		r := e.get(pathSync + "?app=chat")
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" sync", r.body)
		e.has(r, "sync.title", "sync.numbers.title", "sync.numbers.before", "sync.numbers.after", "sync.numbers.note", "sync.decide.title", "sync.decide.text",
			"sync.approve", "sync.reject", "sync.changes.title", "sync.change.removed", "sync.change.disabled")
		cat := e.h.Renderer().Bundle().Catalog(lang)
		for _, want := range []string{e.text("sync.text", "app", "chat", "lost", "312", "before", cat.Num(1248)), `<span class="strong">936</span>`,
			`name="app" value="chat"`, `name="id" value="h1"`, `name="decision" value="approve"`, `name="decision" value="reject"`,
			`<span class="cell-sub mono">` + dnKoval + `</span>`, "&lt;b&gt;x&lt;/b&gt;"} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %q", lang, want)
			}
		}
		if strings.Contains(r.body, "something new") {
			t.Errorf("%s: the page shows an unknown change by its name", lang)
		}

		// A long list is cut, and the page says by how much.
		e.core.set(func(f *fakeCore) {
			h := f.held["chat"]
			h.Changes = make([]core.HeldChange, changesShown+12)
			for i := range h.Changes {
				h.Changes[i] = core.HeldChange{Account: "user", Change: "removed"}
			}
			f.held["chat"] = h
		})
		r = e.get(pathSync + "?app=chat")
		if n := strings.Count(r.body, `<span class="cell-name">user</span>`); n != changesShown {
			t.Errorf("%s: %d accounts shown", lang, n)
		}
		if !strings.Contains(r.body, cat.N("sync.more", 12)) {
			t.Errorf("%s: the page does not say how many accounts it leaves out", lang)
		}

		// No list of changes.
		e.core.set(func(f *fakeCore) {
			h := f.held["chat"]
			h.Changes = nil
			f.held["chat"] = h
		})
		e.has(e.get(pathSync+"?app=chat"), "sync.changes.none")
	}

	e := actionEnv(t, core.RoleAdmin)
	for _, target := range []string{pathSync, pathSync + "?app=", pathSync + "?app=" + strings.Repeat("a", 129)} {
		if r := e.get(target); r.Code != http.StatusNotFound {
			t.Errorf("%s: %d", target, r.Code)
		}
	}
	e.core.failWith("held", coreError(http.StatusServiceUnavailable, "unavailable"))
	if r := e.get(pathSync + "?app=chat"); r.Code != http.StatusServiceUnavailable {
		t.Errorf("the core is down: %d", r.Code)
	}
}

// TestTransition_Form: the page of an application with own passwords
// sets the end of its transition period.
func TestTransition_Form(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(appHref("chat"))
	e.has(r, "apps.date.title", "apps.date.configured", "apps.date.save")
	e.hasNot(r, "apps.date.stored", "apps.date.reset", "apps.date.error")
	if n := strings.Count(r.body, `action="/apps/transition"`); n != 1 {
		t.Errorf("%d forms on the page of an application with own passwords", n)
	}
	for _, want := range []string{`name="app" value="chat"`, `name="until" type="date" value="2027-01-09"`, e.text("apps.date.label", "app", "chat"),
		e.text("apps.date.last", "date", "9 Jan 2027")} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	// An ended period keeps its form: the date can be moved.
	if r := e.get(appHref("wiki")); !strings.Contains(r.body, `name="until" type="date" value="2026-12-09"`) ||
		!strings.Contains(r.body, e.text("apps.date.ended", "date", "9 Dec 2026")) {
		t.Error("the ended period of wiki is not shown with its form")
	}
	if r := e.get(appHref("crm")); strings.Contains(r.body, `action="/apps/transition"`) || strings.Contains(r.body, e.text("apps.date.title")) {
		t.Error("an application without own passwords has a date")
	}

	// A value that is not a day: the form again, and the core is not asked.
	for _, value := range []string{"", "soon", "2027-13-40", strings.Repeat("9", 40)} {
		r = e.act(pathTransition, url.Values{"app": {"chat"}, "until": {value}})
		if r.Code != http.StatusUnprocessableEntity || strings.Count(r.body, e.text("apps.date.error")) != 1 || !strings.Contains(r.body, `aria-invalid="true" autofocus`) {
			t.Errorf("%q: %d", value, r.Code)
		}
	}
	if e.core.called("transition ") != 0 {
		t.Error("the core was asked with a value that is not a day")
	}
	e.core.failWith("transition", coreError(http.StatusBadRequest, "bad_request"))
	if r := e.act(pathTransition, url.Values{"app": {"chat"}, "until": {"2027-02-01"}}); r.Code != http.StatusUnprocessableEntity {
		t.Errorf("a refusal of the core: %d", r.Code)
	}
	e.core.failWith("transition", nil)

	// A stored date says so and can go back to the configuration.
	if r := e.act(pathTransition, url.Values{"app": {"chat"}, "until": {"2027-02-01"}}); r.Code != http.StatusSeeOther {
		t.Fatalf("%d", r.Code)
	}
	r = e.get(appHref("chat"))
	e.has(r, "apps.date.stored", "apps.date.reset")
	if !strings.Contains(r.body, `value="2027-02-01"`) || strings.Count(r.body, `name="reset" value="1"`) != 1 {
		t.Error("the stored date is not shown with its button")
	}

	// An operator and a viewer do not open the page.
	for _, role := range []string{core.RoleOperator, core.RoleViewer} {
		e := actionEnv(t, role)
		r := e.get(appHref("chat"))
		e.hasNot(r, "apps.date.title")
		if r.Code != http.StatusForbidden || strings.Contains(r.body, `action="/apps/transition"`) {
			t.Errorf("%s: %d, or the page offers the date", role, r.Code)
		}
	}
}

// TestSettings_Form: an administrator changes the settings in a form;
// only the changed values are stored (docs/web-api.md «Settings»).
func TestSettings_Form(t *testing.T) {
	t.Parallel()
	e := actionEnv(t, core.RoleAdmin)
	r := e.get(pathSettings)
	for _, want := range []string{`<form class="settings-form" method="post" action="/settings">`, `name="csrf" value="` + testCSRF + `"`,
		`name="min_length" type="number" inputmode="numeric" min="8" max="128" step="1" required value="15"`,
		`name="max_length" type="number" inputmode="numeric" min="8" max="1024" step="1" required value="128"`,
		`name="history" type="number" inputmode="numeric" min="0" max="24" step="1" required value="5"`,
		`name="link_minutes" type="number" inputmode="numeric" min="5" max="1440" step="1" required value="30"`,
		`name="deny_username" type="checkbox" value="1" checked`, `name="require_upper" type="checkbox" value="1" aria`,
		`name="generator_kind" value="words" checked`, `name="generator_kind" value="chars">`,
		`name="org_name" type="text" autocomplete="off" maxlength="128" value="Example Org"`, `maxlength="512"`, `>help@example.org</textarea>`,
		"From 8 to 128."} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the form lacks %s", want)
		}
	}
	e.has(r, "settings.save", "settings.discard", "settings.unit.minutes", "settings.unit.characters")
	e.hasNot(r, "settings.error")

	save := func(change func(v url.Values)) core.SettingsUpdate {
		t.Helper()
		form := settingsValues()
		change(form)
		if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/settings?notice=saved" {
			t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
		}
		return e.core.put
	}
	// Nothing changed: nothing is stored.
	up := save(func(url.Values) {})
	if up.LinkTTLS != nil || up.Policy == nil || *up.Policy != (core.PolicyOverride{}) || up.Page == nil || *up.Page != (core.UserPageOverride{}) {
		t.Errorf("an unchanged form stores %+v", up)
	}
	// Changed values are stored, the others are not.
	up = save(func(v url.Values) {
		v.Set("min_length", "20")
		v.Set("require_digit", "1")
		v.Del("deny_username")
		v.Set("link_minutes", "60")
		v.Set("generator_kind", "chars")
		v.Set("generator_length", "24")
		v.Set("org_name", "")
		v.Set("support_contacts", " help@example.org\r\nRoom 12 \r\n")
	})
	pol, pg := up.Policy, up.Page
	if pol.MinLength == nil || *pol.MinLength != 20 || pol.RequireDigit == nil || !*pol.RequireDigit || pol.DenyUsername == nil || *pol.DenyUsername ||
		pol.MaxLength != nil || pol.History != nil || pol.RequireUpper != nil {
		t.Errorf("the policy stores %+v", *pol)
	}
	if up.LinkTTLS == nil || *up.LinkTTLS != 3600 {
		t.Errorf("the lifetime of links: %v", up.LinkTTLS)
	}
	if pg.Generator.Kind == nil || *pg.Generator.Kind != "chars" || pg.Generator.Length == nil || *pg.Generator.Length != 24 || pg.Generator.Words != nil ||
		pg.OrgName == nil || *pg.OrgName != "" || pg.SupportContacts == nil || *pg.SupportContacts != "help@example.org\nRoom 12" {
		t.Errorf("the page stores %+v", *pg)
	}

	// A stored value the form does not change stays stored; one set back
	// to the configuration is dropped.
	e.core.set(func(f *fakeCore) {
		f.settings.Policy.Stored.MinLength, f.settings.Policy.Effective.MinLength = ptr(20), 20
		f.settings.Policy.Stored.History, f.settings.Policy.Effective.History = ptr(10), 10
		f.settings.Link.StoredS, f.settings.Link.EffectiveS = ptr(int64(3600)), 3600
		f.settings.Page.Stored.OrgName, f.settings.Page.Effective.OrgName = ptr("Other Org"), "Other Org"
	})
	up = save(func(v url.Values) {
		v.Set("min_length", "20")
		v.Set("history", "5")
		v.Set("link_minutes", "60")
		v.Set("org_name", "Example Org")
	})
	if up.Policy.MinLength == nil || *up.Policy.MinLength != 20 || up.Policy.History != nil || up.LinkTTLS == nil || *up.LinkTTLS != 3600 || up.Page.OrgName != nil {
		t.Errorf("stored values: %+v %+v %v", *up.Policy, *up.Page, up.LinkTTLS)
	}
	up = save(func(v url.Values) {
		v.Set("min_length", "20")
		v.Set("history", "10")
		v.Set("link_minutes", "30")
		v.Set("org_name", "Other Org")
	})
	if up.LinkTTLS != nil || up.Policy.History == nil || *up.Policy.History != 10 || up.Page.OrgName == nil {
		t.Errorf("stored values: %+v %+v %v", *up.Policy, *up.Page, up.LinkTTLS)
	}
	e.has(e.get("/settings?notice=saved"), "done.saved")
}

// TestSettings_Refused: values out of bounds are refused with the form
// shown again, and nothing is stored.
func TestSettings_Refused(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		cat := e.h.Renderer().Bundle().Catalog(lang)
		cases := []struct {
			field, value string
			message      string
		}{
			{"min_length", "7", cat.T("settings.number_error", "min", "8", "max", "128")},
			{"min_length", "129", cat.T("settings.number_error", "min", "8", "max", "128")},
			{"min_length", "", cat.T("settings.number_error", "min", "8", "max", "128")},
			{"min_length", "15.5", cat.T("settings.number_error", "min", "8", "max", "128")},
			{"max_length", "1025", cat.T("settings.number_error", "min", "8", "max", cat.Num(1024))},
			{"max_length", "14", cat.T("settings.max_length.error")},
			{"history", "25", cat.T("settings.number_error", "min", "0", "max", "24")},
			{"history", "-1", cat.T("settings.number_error", "min", "0", "max", "24")},
			{"link_minutes", "4", cat.T("settings.number_error", "min", "5", "max", cat.Num(1440))},
			{"link_minutes", "1441", cat.T("settings.number_error", "min", "5", "max", cat.Num(1440))},
			{"generator_words", "2", cat.T("settings.number_error", "min", "3", "max", "8")},
			{"generator_length", "129", cat.T("settings.number_error", "min", "8", "max", "128")},
			{"org_name", strings.Repeat("я", 129), cat.N("settings.text_error", 128)},
			{"support_contacts", strings.Repeat("x", 513), cat.N("settings.text_error", 512)},
		}
		for _, tc := range cases {
			form := settingsValues()
			form.Set(tc.field, tc.value)
			r := e.act(pathSettings, form)
			if r.Code != http.StatusUnprocessableEntity {
				t.Errorf("%s %s=%q: %d", lang, tc.field, tc.value, r.Code)
				continue
			}
			webtest.CheckNoInline(t, lang+" settings "+tc.field, r.body)
			e.has(r, "settings.error")
			if strings.Count(r.body, `class="field-error"`) != 1 || !strings.Contains(r.body, `<span class="field-error" id="s-`+tc.field+`-error">`+tc.message+`</span>`) {
				t.Errorf("%s %s=%q: the field is not marked with %q", lang, tc.field, tc.value, tc.message)
			}
			// The other values of the form are kept.
			if !strings.Contains(r.body, `name="history" type="number" inputmode="numeric" min="0" max="24" step="1" required value="`+form.Get("history")+`"`) {
				t.Errorf("%s %s=%q: the form lost its values", lang, tc.field, tc.value)
			}
		}
		// A kind of the generator the form does not offer.
		form := settingsValues()
		form.Set("generator_kind", "dice")
		if r := e.act(pathSettings, form); r.Code != http.StatusUnprocessableEntity {
			t.Errorf("%s: an unknown kind: %d", lang, r.Code)
		}
		if e.core.called("settings-put") != 0 {
			t.Errorf("%s: refused values reached the core", lang)
		}
		// The core refuses what the form let through.
		e.core.failWith("settings-put", coreError(http.StatusBadRequest, "bad_request"))
		r := e.act(pathSettings, settingsValues())
		if r.Code != http.StatusUnprocessableEntity || strings.Contains(r.body, `class="field-error"`) {
			t.Errorf("%s: a refusal of the core: %d", lang, r.Code)
		}
		e.has(r, "settings.error")
	}
}

// TestSettings_ProxyForm: without own passwords the form has the
// lifetime of links alone and stores nothing else.
func TestSettings_ProxyForm(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.core.mode = core.ModeProxy
	e.signIn()
	r := e.get(pathSettings)
	if !strings.Contains(r.body, `name="link_minutes"`) || strings.Contains(r.body, `name="min_length"`) || strings.Contains(r.body, `name="org_name"`) {
		t.Error("the form of the proxy mode has other fields than the lifetime of links")
	}
	form := settingsValues()
	form.Set("link_minutes", "45")
	form.Set("min_length", "1")
	if r := e.act(pathSettings, form); r.Code != http.StatusSeeOther {
		t.Fatalf("%d", r.Code)
	}
	if up := e.core.put; up.Policy != nil || up.Page != nil || up.LinkTTLS == nil || *up.LinkTTLS != 2700 {
		t.Errorf("stored: %+v", up)
	}
}

// TestLink_FullAddress: a core that knows the address of the user page
// gives the link as a full address; the panel shows it instead of the
// code, once, and nothing that is not such an address.
func TestLink_FullAddress(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleOperator)
		e.lang = langHeader[lang]
		e.core.linkURL = testLinkURL
		r := e.act(pathUserLink, url.Values{"account": {dnKoval}})
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		webtest.CheckNoInline(t, lang+" link", r.body)
		if strings.Count(r.body, testLinkCode) != 1 || !strings.Contains(r.body, `<span class="created-code" id="created-code">`+testLinkURL+`</span>`) {
			t.Errorf("%s: the address is not shown once", lang)
		}
		for _, want := range []string{e.text("link.url.hint"), ` hidden>` + e.text("link.url.copy") + `</button>`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the answer lacks %q", lang, want)
			}
		}
		for _, not := range []string{e.text("user.link.hint"), e.text("link.copy") + `</button>`, `href="` + testLinkURL} {
			if strings.Contains(r.body, not) {
				t.Errorf("%s: the answer has %q", lang, not)
			}
		}
		if strings.Contains(e.logs.String(), testLinkCode) {
			t.Errorf("%s: the log has the code of the link", lang)
		}
	}
	// An address that is not an https address ending with this code is
	// not shown: the code alone is.
	for _, bad := range []string{
		"http://password.example.org/set-password#" + testLinkCode,
		"javascript:alert(1)#" + testLinkCode,
		"https://password.example.org/set-password#0000-0000-0000",
		"https://password.example.org/set-password",
		"https://password.example.org/set password#" + testLinkCode,
		"https://password.example.org/" + strings.Repeat("a", maxLinkURL) + "#" + testLinkCode,
	} {
		e := actionEnv(t, core.RoleOperator)
		e.core.linkURL = bad
		r := e.act(pathUserLink, url.Values{"account": {dnKoval}})
		if r.Code != http.StatusOK || !strings.Contains(r.body, `id="created-code">`+testLinkCode+`</span>`) {
			t.Errorf("%.60q: status %d, the code is not shown alone", bad, r.Code)
		}
		e.has(r, "user.link.hint", "link.copy")
		e.hasNot(r, "link.url.hint", "link.url.copy")
	}
	// A link to sign in to the console is the address of the link page of
	// the console, not of the user page.
	e := actionEnv(t, core.RoleAdmin)
	e.core.linkURL = testLinkURL
	r := e.act(pathAdminLink, url.Values{"account": {"m.bondar"}})
	if r.Code != http.StatusOK || !strings.Contains(r.body, `id="created-code">`+testOrigin+`/connect#`+testLinkCode+`</span>`) || strings.Contains(r.body, testLinkURL) {
		t.Errorf("administrator link: %d", r.Code)
	}
	e.has(r, "link.url.hint", "link.url.copy")
}

// actionsDiff lists how the card with its forms differs from the mockup
// admin-user-actions.html. The mockup draws the block form and a created
// link at once; the panel shows each in the answer of its own request.
// The core of the test knows the address of the user page, so the link
// is shown as its full address, as in the mockup. names and noName are
// the differences of the card itself (userDiff).
var actionsDiff = map[string]struct {
	names, noName []string
	// form is the block form; link the created link of the mockup and
	// created the one of the page.
	form, link, created []string
	// set and linked are the state of the password before and after a
	// link is created.
	set, linked string
}{
	"en": {
		names:  []string{"/ Olena Koval", "Olena Koval", "Olena Koval", "o.koval Temporary lock until 10:46", "Until 10:46, after 10 failed sign-ins. Last address: 198.51.100.7 In the application chat A temporary lock ends by itself."},
		noName: []string{"/ o.koval", "o.koval", "o.koval", "o.koval@example.org Temporary lock until 10:46", "Until 10:46, after 10 failed sign-ins. In the application chat A temporary lock ends by itself.", "Skip to content"},
		form:   []string{"Reason", "Recorded in the history and sent with the event", "Until (optional)", "Empty: until an administrator removes the block", "Block", "Cancel"},
		link: []string{"Password link for Olena Koval https://password.example.org/set-password#7KQ4-M2XD-9TPA Shown only once. Works once, valid for 30 minutes, until 11:12. " +
			"Send it to the user, or dictate the part after #. The user enters their user name themselves."},
		created: []string{"Password link for o.koval https://password.example.org/set-password#7KQ4-M2XD-9TPA Shown only once. Works once, valid for 30 minutes, until 11:15. " +
			"Send it to the user, or dictate the part after #. The user enters their user name themselves."},
		set:    "Set 3 months ago With a password link the user sets a new password on the user page. The current password works until then.",
		linked: "Password link created, valid until 11:15 With a password link the user sets a new password on the user page. The current password works until then.",
	},
	"uk": {
		names:  []string{"/ Olena Koval", "Olena Koval", "Olena Koval", "o.koval Тимчасове блокування до 10:46", "До 10:46, після 10 невдалих входів. Остання адреса: 198.51.100.7 У застосунку chat Тимчасове блокування минає саме."},
		noName: []string{"/ o.koval", "o.koval", "o.koval", "o.koval@example.org Тимчасове блокування до 10:46", "До 10:46, після 10 невдалих входів. У застосунку chat Тимчасове блокування минає саме.", "Перейти до вмісту"},
		form:   []string{"Причина", "Записується в історію і надсилається разом із подією", "До (необовʼязково)", "Порожньо: доки адміністратор не зніме блокування", "Заблокувати", "Скасувати"},
		link: []string{"Посилання для встановлення пароля: Olena Koval https://password.example.org/set-password#7KQ4-M2XD-9TPA Показується лише один раз. Діє один раз, 30 хвилин, до 11:12. " +
			"Надішліть його користувачеві або продиктуйте частину після #. Імʼя користувача людина вводить сама."},
		created: []string{"Посилання для встановлення пароля: o.koval https://password.example.org/set-password#7KQ4-M2XD-9TPA Показується лише один раз. Діє один раз, 30 хвилин, до 11:15. " +
			"Надішліть його користувачеві або продиктуйте частину після #. Імʼя користувача людина вводить сама."},
		set:    "Встановлено 3 місяці тому За посиланням користувач встановлює новий пароль на сторінці користувача. Чинний пароль діє, доки не встановлено новий.",
		linked: "Створено посилання для пароля, діє до 11:15 За посиланням користувач встановлює новий пароль на сторінці користувача. Чинний пароль діє, доки не встановлено новий.",
	},
}

// TestUserActions_MatchMockup compares the card with the block form open
// and the card with a created link with their mockup in both languages
// (SPEC §21.3).
func TestUserActions_MatchMockup(t *testing.T) {
	t.Parallel()
	join := func(lists ...[]string) []string {
		var out []string
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		e.core.linkURL = testLinkURL
		e.signIn()
		d := actionsDiff[lang]
		mock := mockupText(t, lang, "admin-user-actions.html")

		// The block form; the mockup has the "Done" of a created link too.
		r := e.get(cardHref(dnKoval) + "&open=block")
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		sameText(t, lang+"/admin-user-actions.html (block form)", pageText(r.body, false), mock,
			join(d.names, d.link, []string{e.text("link.url.copy"), e.text("link.done")}), d.noName)

		// A created link: the block form is closed, and the card offers no
		// second link while this one is shown.
		r = e.act(pathUserLink, url.Values{"account": {dnKoval}})
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		sameText(t, lang+"/admin-user-actions.html (created link)", pageText(r.body, false), mock,
			join(d.names, d.form, d.link, []string{e.text("user.link.create"), d.set}), join(d.noName, d.created, []string{d.linked}))
	}
}

// TestSpray_Text: the start of password spraying names the number of
// accounts, and the address when there is one.
func TestSpray_Text(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	cat := e.h.Renderer().Bundle().Catalog("en")
	event := func(data map[string]any) core.Event { return core.Event{Event: "attack_start", Data: data} }
	cases := []struct {
		data          map[string]any
		text, address string
	}{
		{map[string]any{"kind": "spray", "accounts_count": float64(14), "ips": []any{"203.0.113.24"}}, "Password spraying suspected: 14 accounts from one address", "203.0.113.24"},
		{map[string]any{"kind": "spray", "accounts_count": float64(1), "ips": []any{"203.0.113.24"}}, "Password spraying suspected: 1 account from one address", "203.0.113.24"},
		{map[string]any{"kind": "spray", "accounts_count": float64(20), "ips": []any{"203.0.113.24", "203.0.113.25"}}, "Password spraying suspected: 20 accounts", ""},
		{map[string]any{"kind": "spray", "accounts_count": float64(20)}, "Password spraying suspected: 20 accounts", ""},
		{map[string]any{"kind": "spray", "accounts_count": "many", "ips": []any{7, ""}}, "Attack suspected", ""},
		{map[string]any{"kind": "stuffing", "accounts_count": float64(20), "ips": []any{"203.0.113.24"}}, "Attack suspected", "203.0.113.24"},
		{nil, "Attack suspected", ""},
	}
	for _, tc := range cases {
		v := eventOf(cat, event(tc.data), testNow)
		if v.Text != tc.text || v.Address != tc.address {
			t.Errorf("%v: %q from %q", tc.data, v.Text, v.Address)
		}
	}
	// The address of the event itself comes first.
	ev := event(map[string]any{"kind": "spray", "accounts_count": float64(3), "ips": []any{"203.0.113.24"}})
	ev.ClientIP = "198.51.100.1"
	if v := eventOf(cat, ev, testNow); v.Address != "198.51.100.1" {
		t.Errorf("the address is %q", v.Address)
	}
}
