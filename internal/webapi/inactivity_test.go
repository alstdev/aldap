package webapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/events"
)

// TestInactivity_Panel (SPEC §34.3, §34.4): every role reads the list
// with the filter of the API; operator and admin give access back with a
// fresh 2FA code, the core gets the role and the source of the session;
// viewer is refused; the action is audited with the account and the
// application.
func TestInactivity_Panel(t *testing.T) {
	p := &fakePanel{}
	date := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	p.inactive = api.InactivityList{On: true, Locked: 1, Entries: []api.InactiveEntry{{Account: "dan", Kind: api.InactiveKindAccount, State: api.InactiveLocked, Date: &date}}}
	e, dir := dirEnv(t, withPanel(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	vw := &fakeAdmin{key: "k-vw", name: "vera", role: viewer, enrolled: true}
	dir.add(op)
	dir.add(vw)
	sv, s := e.sessionOf(vw), e.sessionOf(op)

	r := e.as(sv, "GET", "inactivity?kind=app&state=inactive_soon&within=168h&profile=wiki&account=dan", nil)
	if r.status != http.StatusOK || !strings.Contains(string(r.body), `"state":"inactive_locked"`) {
		t.Fatalf("viewer reads the list: %d %s", r.status, r.body)
	}
	if !slices.Contains(p.noted(), "inactivity dan 168h0m0s app inactive_soon wiki") {
		t.Fatalf("the core was asked: %v", p.noted())
	}
	for _, q := range []string{"kind=main", "state=locked", "within=-1h", "within=soon", "account=" + strings.Repeat("a", 257)} {
		before := len(p.noted())
		if r := e.as(sv, "GET", "inactivity?"+q, nil); r.status != http.StatusBadRequest {
			t.Errorf("%s: %d %s", q, r.status, r.body)
		}
		if len(p.noted()) != before {
			t.Errorf("%s reached the core", q)
		}
	}

	if r := e.as(sv, "POST", "users/dan/restore-access", api.RestoreAccess{}); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("viewer restores: %d %s", r.status, r.body)
	}
	if r := e.as(s, "POST", "users/dan/restore-access", map[string]string{"profile": "wiki", "by": "x"}); r.status != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d %s", r.status, r.body)
	}
	if r := e.as(s, "POST", "users/dan/restore-access", api.RestoreAccess{Profile: strings.Repeat("a", maxParamLen+1)}); r.status != http.StatusBadRequest {
		t.Fatalf("a long profile: %d %s", r.status, r.body)
	}
	for _, body := range []api.RestoreAccess{{}, {Profile: "wiki"}} {
		if r := e.as(s, "POST", "users/dan/restore-access", body); r.status != http.StatusNoContent {
			t.Fatalf("operator %+v: %d %s", body, r.status, r.body)
		}
	}
	for _, want := range []string{"restore dan  by olga from panel as operator", "restore dan wiki by olga from panel as operator"} {
		if !slices.Contains(p.noted(), want) {
			t.Fatalf("the core was not asked %q: %v", want, p.noted())
		}
	}
	var targets []string
	for _, ev := range e.ev.all() {
		if ev.Event == events.AdminAction && ev.Data["action"] == ActionRestoreAccess {
			if ev.Data["by"] != "olga" {
				t.Errorf("admin_action by %v", ev.Data["by"])
			}
			targets = append(targets, fmt.Sprint(ev.Data["target"]))
		}
	}
	if strings.Join(targets, ",") != "dan,dan@wiki" {
		t.Fatalf("admin_action targets: %v", targets)
	}

	// The core refuses an account with a role for an operator and one
	// that is not locked.
	p.err = fmt.Errorf("%w: only the role admin", api.ErrForbidden)
	if r := e.as(s, "POST", "users/bob/restore-access", api.RestoreAccess{}); r.status != http.StatusForbidden {
		t.Errorf("refused by the core: %d %s", r.status, r.body)
	}
	p.err = fmt.Errorf("%w: not locked for inactivity", api.ErrNotFound)
	if r := e.as(s, "POST", "users/bob/restore-access", api.RestoreAccess{}); r.status != http.StatusNotFound {
		t.Errorf("not locked: %d %s", r.status, r.body)
	}
	p.err = nil

	// A sensitive action: an old 2FA check asks for a fresh code.
	e.clk.add(e.web.Admin.StepUpAfter.D() + time.Second)
	if r := e.as(s, "POST", "users/dan/restore-access", api.RestoreAccess{}); r.status != http.StatusForbidden || r.code() != "step_up_required" {
		t.Fatalf("no fresh code asked: %d %s", r.status, r.code())
	}
}

// TestPortal_RestoreAccess (SPEC §34.4): a person gives their own access
// to an application back with a 2FA code; a wrong code is counted and
// audited; an application given back by IT, an account without 2FA and
// an access that is not locked are refused with their own codes.
func TestPortal_RestoreAccess(t *testing.T) {
	e, page := pageEnv(t)
	victor := page.users["k-victor"]
	victor.inactive = map[string]bool{"wiki": true, "chat": true}
	first := e.signIn("victor", victorPass)
	r := e.page(first, "POST", "login/code", CodeRequest{Code: e.codeOf(victorSecret)})
	if r.status != http.StatusOK {
		t.Fatalf("sign-in of victor: %d %s", r.status, r.body)
	}
	var v PortalLogin
	if err := json.Unmarshal(r.body, &v); err != nil {
		t.Fatal(err)
	}
	restore := func(l PortalLogin, profile, code string) resp {
		return e.page(l, "POST", "restore-access", PortalRestoreRequest{Profile: profile, Code: code})
	}
	if r := restore(v, "wiki", "000000"); r.status != http.StatusForbidden || r.code() != "invalid_code" || !victor.inactive["wiki"] {
		t.Fatalf("wrong code: %d %s", r.status, r.body)
	}
	if e.ev.count(events.WebLoginFail, ReasonTOTPInvalid) != 1 {
		t.Error("a wrong code is not in the audit")
	}
	e.clk.add(30 * time.Second)
	if r := restore(v, "wiki", e.codeOf(victorSecret)); r.status != http.StatusNoContent || victor.inactive["wiki"] {
		t.Fatalf("restore: %d %s", r.status, r.body)
	}
	if r := restore(v, "wiki", e.codeOf(victorSecret)); r.status != http.StatusNotFound {
		t.Fatalf("not locked any more: %d %s", r.status, r.body)
	}
	if r := e.page(v, "POST", "restore-access", map[string]string{"profile": "chat", "code": "1", "account": "uma"}); r.status != http.StatusBadRequest {
		t.Fatalf("an unknown field: %d %s", r.status, r.body)
	}
	if r := restore(v, strings.Repeat("a", maxParamLen+1), "1"); r.status != http.StatusBadRequest {
		t.Fatalf("a long profile: %d %s", r.status, r.body)
	}
	victor.adminRestore = true
	if r := restore(v, "chat", e.codeOf(victorSecret)); r.status != http.StatusForbidden || r.code() != "restore_by_admin" || !victor.inactive["chat"] {
		t.Fatalf("given back by IT: %d %s", r.status, r.body)
	}
	victor.adminRestore = false

	// Without 2FA the page cannot give access back.
	uma := page.users["k-uma"]
	uma.inactive = map[string]bool{"wiki": true}
	l := e.signIn("uma", umaPass)
	if r := restore(l, "wiki", "123456"); r.status != http.StatusForbidden || r.code() != "no_totp" || !uma.inactive["wiki"] {
		t.Fatalf("without 2FA: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "POST", "restore-access", PortalRestoreRequest{Profile: "wiki", Code: "1"}); r.status != http.StatusUnauthorized {
		t.Fatalf("without a session: %d %s", r.status, r.body)
	}
}
