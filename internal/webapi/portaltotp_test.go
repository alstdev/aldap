package webapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/totp"
	"aldap/internal/web/core"
)

// appLinkEnv is a page where wendy, who has only the password of the
// directory, holds a link for connecting 2FA.
func appLinkEnv(t *testing.T, opts ...envOpt) (*env, *fakePortal, *fakeUser) {
	t.Helper()
	e, page := pageEnv(t, opts...)
	wendy := page.users["k-wendy"]
	wendy.appLink = linkCode
	return e, page, wendy
}

// TestPortalTOTPLink_Steps: the three steps connect 2FA; every refused
// pair is one and the same answer, and the answers of the password and of
// the code are told apart from it only with the right pair.
func TestPortalTOTPLink_Steps(t *testing.T) {
	t.Parallel()
	e, page, wendy := appLinkEnv(t, withLimits(6, 50))
	page.users["k-xavier"].appLink = linkCode // no access
	page.users["k-victor"].appLink = linkCode // connected already
	page.users["k-uma"].link = linkCode       // a link for another purpose
	call := func(step string, body any) resp { return e.page(PortalLogin{}, "POST", "totp-link/"+step, body) }

	var first []byte
	for i, tc := range []struct{ name, link string }{{"nobody", linkCode}, {"wendy", "ZZZZ-ZZZZ-ZZZZ"}, {"xavier", linkCode}, {"victor", linkCode}, {"uma", linkCode}} {
		r := call("check", LinkCheckRequest{Username: tc.name, Link: tc.link})
		if r.status != http.StatusForbidden || r.code() != "invalid_link" {
			t.Fatalf("%s: %d %s", tc.name, r.status, r.body)
		}
		if first == nil {
			first = r.body
		} else if !bytes.Equal(first, r.body) {
			t.Errorf("%s: the answer differs", tc.name)
		}
		if got := e.ev.count(events.WebLoginFail, ReasonLinkInvalid); got != i+1 {
			t.Errorf("%s: %d web_login_fail{link_invalid}", tc.name, got)
		}
	}
	for step, body := range map[string]any{
		"start":   TOTPLinkStartRequest{Username: "nobody", Link: linkCode, Password: wendyDir},
		"confirm": TOTPLinkConfirmRequest{Username: "nobody", Link: linkCode, Code: "123456"},
	} {
		if r := call(step, body); r.status != http.StatusForbidden || !bytes.Equal(first, r.body) {
			t.Errorf("%s of a wrong pair: %d %s", step, r.status, r.body)
		}
	}
	if page.binds != 0 {
		t.Fatalf("a wrong pair reached the directory %d times", page.binds)
	}

	if r := call("check", LinkCheckRequest{Username: "wendy", Link: linkCode}); r.status != http.StatusOK {
		t.Fatalf("the right pair: %d %s", r.status, r.body)
	}
	if r := call("confirm", TOTPLinkConfirmRequest{Username: "wendy", Link: linkCode, Code: "123456"}); r.status != http.StatusConflict {
		t.Fatalf("a code before the password: %d %s", r.status, r.body)
	}
	if r := call("start", TOTPLinkStartRequest{Username: "wendy", Link: linkCode, Password: "Wrong-Password-000"}); r.status != http.StatusForbidden || r.code() != "invalid_credentials" {
		t.Fatalf("a wrong password: %d %s", r.status, r.body)
	}
	r := call("start", TOTPLinkStartRequest{Username: "wendy", Link: linkCode, Password: wendyDir})
	var en Enrolment
	if err := json.Unmarshal(r.body, &en); err != nil || r.status != http.StatusOK || en.Account != "wendy" {
		t.Fatalf("start: %d %s (%v)", r.status, r.body, err)
	}
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if r := call("confirm", TOTPLinkConfirmRequest{Username: "wendy", Link: linkCode, Code: "000000"}); r.status != http.StatusForbidden || r.code() != "invalid_code" || wendy.enrolled {
		t.Fatalf("a wrong code: %d %s", r.status, r.body)
	}
	if r := call("confirm", TOTPLinkConfirmRequest{Username: "wendy", Link: linkCode, Code: e.codeOf(secret)}); r.status != http.StatusNoContent || !wendy.enrolled {
		t.Fatalf("the right code: %d %s", r.status, r.body)
	}
	if r := call("check", LinkCheckRequest{Username: "wendy", Link: linkCode}); r.status != http.StatusForbidden || !bytes.Equal(first, r.body) {
		t.Fatalf("a used link: %d %s", r.status, r.body)
	}
	evs, err := json.Marshal(e.ev.all())
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]string{"password": wendyDir, "typed password": "Wrong-Password-000", "link": linkCode, "2FA secret": en.Secret} {
		for where, out := range map[string][]byte{"log": e.logs.Bytes(), "events": evs} {
			if bytes.Contains(out, []byte(s)) {
				t.Errorf("%s in the %s", name, where)
			}
		}
	}
}

// TestPortalTOTPLink_Limits: wrong passwords and wrong codes lock the
// name like every other step; a locked name and a failure of the service
// answer as a wrong pair, and the directory is not asked.
func TestPortalTOTPLink_Limits(t *testing.T) {
	t.Parallel()
	e, page, _ := appLinkEnv(t, withLimits(3, 50))
	start := func(password string) resp {
		return e.page(PortalLogin{}, "POST", "totp-link/start", TOTPLinkStartRequest{Username: "wendy", Link: linkCode, Password: password})
	}
	for i := 0; i < 3; i++ {
		if r := start("Wrong-Password-000"); r.code() != "invalid_credentials" {
			t.Fatalf("attempt %d: %d %s", i+1, r.status, r.body)
		}
	}
	if r := start(wendyDir); r.status != http.StatusForbidden || r.code() != "invalid_link" || page.binds != 3 || e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Fatalf("a locked name: %d %s after %d binds", r.status, r.body, page.binds)
	}

	e, page, _ = appLinkEnv(t, withLimits(2, 50))
	// The directory does not answer: nothing is counted, and the person is
	// told, with the right pair only.
	page.bindErr = ErrDirectoryDown
	for i := 0; i < 4; i++ {
		if r := start(wendyDir); r.status != http.StatusServiceUnavailable || r.code() != "directory_unavailable" {
			t.Fatalf("directory down: %d %s", r.status, r.body)
		}
	}
	// An account locked by the core answers as a wrong password: the lock
	// is not told.
	page.bindErr = ErrPassword
	wrong := start(wendyDir)
	page.bindErr = ErrLocked
	if r := start(wendyDir); r.status != wrong.status || !bytes.Equal(r.body, wrong.body) {
		t.Fatalf("locked by the core: %d %s, a wrong password: %d %s", r.status, r.body, wrong.status, wrong.body)
	}
	page.bindErr = nil
	page.down = true
	for i := 0; i < 4; i++ {
		if r := start(wendyDir); r.status != http.StatusForbidden || r.code() != "invalid_link" {
			t.Fatalf("store locked: %d %s", r.status, r.body)
		}
	}
	page.down = false
	if r := start(wendyDir); r.status != http.StatusOK {
		t.Fatalf("after the failures of the service: %d %s", r.status, r.body)
	}
}

// TestPortalTOTPLink_Notice: before the notice in force is read neither
// step keeps anything and the password does not reach the directory; the
// acknowledgement by this link is one of the same register.
func TestPortalTOTPLink_Notice(t *testing.T) {
	t.Parallel()
	p := newFakePrivacy(1)
	e, page, wendy := appLinkEnv(t, withPrivacy(p), fromLoopback)
	pc, ctx := liveClient(t, e, portalToken), context.Background()
	who := core.Caller{Addr: netip.MustParseAddr(browserIP)}
	if l, err := pc.PortalTOTPLinkCheck(ctx, who, "wendy", linkCode); err != nil || l.Notice != 1 {
		t.Fatalf("check: %+v %v", l, err)
	}
	if _, err := pc.PortalTOTPLinkStart(ctx, who, "wendy", linkCode, wendyDir); !errors.Is(err, core.ErrNoticeRequired) || page.binds != 0 {
		t.Fatalf("the password before the notice: %v, %d binds", err, page.binds)
	}
	if err := pc.PortalLinkNotice(ctx, who, core.LinkPassword, "wendy", linkCode, 1); err == nil {
		t.Fatal("the link was accepted for another purpose")
	}
	if err := pc.PortalLinkNotice(ctx, who, core.LinkTOTP, "wendy", linkCode, 1); err != nil {
		t.Fatalf("the notice: %v", err)
	}
	en, err := pc.PortalTOTPLinkStart(ctx, who, "wendy", linkCode, wendyDir)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := pc.PortalTOTPLinkConfirm(ctx, who, "wendy", linkCode, e.codeOf(secret)); err != nil || !wendy.enrolled {
		t.Fatalf("confirm: %v", err)
	}
}

// codesEnv is a page where wendy and victor have only the password of
// the directory; victor has connected 2FA.
func codesEnv(t *testing.T, opts ...envOpt) (*env, *fakePortal) {
	t.Helper()
	e, page := pageEnv(t, opts...)
	wendy, victor := page.users["k-wendy"], page.users["k-victor"]
	wendy.codes, wendy.transition = true, false
	victor.codes, victor.password, victor.dirPassword = true, "", victorPass
	return e, page
}

func (e *env) codeLogin(name, password, code string) (resp, PortalLogin) {
	e.t.Helper()
	r := e.page(PortalLogin{}, "POST", "login", PortalLoginRequest{Username: name, Password: password, Code: code})
	var l PortalLogin
	if r.status == http.StatusOK {
		if err := json.Unmarshal(r.body, &l); err != nil {
			e.t.Fatal(err)
		}
	}
	return r, l
}

// TestPortalDirectory_Session: a session the password of the directory
// opened makes only the calls that have nothing to do with own passwords;
// every other call of the page answers 404, the same for all, and shows no
// personal data of the account.
func TestPortalDirectory_Session(t *testing.T) {
	t.Parallel()
	e, page := codesEnv(t, withPrivacy(newFakePrivacy(0)))
	r, l := e.codeLogin("victor", victorPass, e.codeOf(victorSecret))
	if r.status != http.StatusOK || l.Step != "" || !l.DirectoryPassword {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	may := map[string]bool{"GET session": true, "POST logout": true, "POST notice": true, "GET account": true, "POST totp/merged": true,
		// The person confirms the own sign-ins with this session too: a 2FA
		// code opened it (SPEC §36.1).
		"POST session/challenge": true, "GET approvals": true, "POST approvals/answer": true,
		"POST approvals/window": true, "POST approvals/not-me": true,
		// The notice is about the sign-in too (SPEC §47.4).
		"GET notice": true,
		// So does the system the person confirms them in (SPEC §36.7).
		"POST systems/code": true, "POST systems/disconnect": true,
		// The person ends the own sessions with the password of this
		// session (SPEC §42.14).
		"POST sessions/end": true}
	n := 0
	for _, rt := range Routes() {
		if rt.App != AppPortal || !rt.Session {
			continue
		}
		path := strings.TrimPrefix(rt.Path, portalPrefix)
		if may[rt.Method+" "+path] {
			delete(may, rt.Method+" "+path)
			continue
		}
		n++
		if r := e.page(l, rt.Method, path, struct{}{}); r.status != http.StatusNotFound || r.code() != "not_found" {
			t.Errorf("%s %s: %d %s", rt.Method, path, r.status, r.body)
		}
	}
	if n == 0 || len(may) != 0 {
		t.Fatalf("%d refused calls; not found: %v", n, may)
	}
	var acc PortalAccount
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &acc) != nil || !acc.DirectoryPassword || !acc.TOTP || acc.Privacy != nil {
		t.Errorf("account: %d %s", r.status, r.body)
	}
	// 2FA that is gone, or an own password, ends the session.
	page.users["k-victor"].enrolled = false
	if e.alive(l) {
		t.Error("the session outlived its 2FA")
	}
}

// TestPortalDirectory_PersonalData: where nobody has an own password the
// session of the password of the directory makes the calls of the personal
// data section too, and its account shows the section.
func TestPortalDirectory_PersonalData(t *testing.T) {
	t.Parallel()
	e, _ := codesEnv(t, withPrivacy(newFakePrivacy(0)), inProxy)
	r, l := e.codeLogin("victor", victorPass, e.codeOf(victorSecret))
	if r.status != http.StatusOK || !l.DirectoryPassword || !l.PersonalData {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	var acc PortalAccount
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &acc) != nil || !acc.DirectoryPassword || acc.Privacy == nil {
		t.Errorf("account: %d %s", r.status, r.body)
	}
	for _, rt := range Routes() {
		if rt.App != AppPortal || !rt.Session || !rt.Privacy {
			continue
		}
		path := strings.TrimPrefix(rt.Path, portalPrefix)
		if r := e.page(l, rt.Method, path, struct{}{}); r.code() == "not_found" && !strings.Contains(path, "{") {
			t.Errorf("%s %s: %d %s", rt.Method, path, r.status, r.body)
		}
	}
	if r := e.page(l, "POST", "password/change", struct{}{}); r.status != http.StatusNotFound || r.code() != "not_found" {
		t.Errorf("a call of own passwords: %d %s", r.status, r.body)
	}
}

// TestPortalDirectory_Refusals: every refusal is one and the same answer;
// a wrong code never reaches the directory; refusals lock the name.
func TestPortalDirectory_Refusals(t *testing.T) {
	t.Parallel()
	e, page := codesEnv(t, withLimits(6, 50))
	var first []byte
	for _, tc := range []struct{ what, name, password, code, reason string }{
		{"wrong code", "victor", victorPass, "000000", ReasonTOTPInvalid},
		{"no code", "victor", victorPass, "", ReasonTOTPInvalid},
		{"outside the window", "wendy", wendyDir, "", ReasonNotEnrolled},
		{"a code without 2FA", "wendy", wendyDir, "123456", ReasonNotEnrolled},
		{"own password, wrong code", "uma", "Wrong-Password-000", "123456", ReasonInvalid},
	} {
		before := e.ev.count(events.WebLoginFail, tc.reason)
		r, _ := e.codeLogin(tc.name, tc.password, tc.code)
		if first == nil {
			first = r.body
		}
		if r.status != http.StatusUnauthorized || r.code() != "invalid_credentials" || !bytes.Equal(first, r.body) {
			t.Errorf("%s: %d %s", tc.what, r.status, r.body)
		}
		if got := e.ev.count(events.WebLoginFail, tc.reason); got != before+1 {
			t.Errorf("%s: %d web_login_fail{%s}, want %d", tc.what, got, tc.reason, before+1)
		}
	}
	if page.binds != 0 {
		t.Errorf("the directory was asked %d times", page.binds)
	}

	e, _ = codesEnv(t, withLimits(3, 50))
	for i := 0; i < 3; i++ {
		e.codeLogin("victor", victorPass, "000000")
	}
	if r, _ := e.codeLogin("victor", victorPass, e.codeOf(victorSecret)); r.status != http.StatusUnauthorized || e.ev.count(events.WebLoginFail, ReasonBlocked) != 1 {
		t.Errorf("a locked name: %d %s", r.status, r.body)
	}
}

// TestPortalLogin_CodeWithOwnPassword: a code typed with an own password
// is checked at once and opens the session without a second step; a wrong
// one is refused like a wrong password and opens nothing.
func TestPortalLogin_CodeWithOwnPassword(t *testing.T) {
	t.Parallel()
	e, _ := pageEnv(t)
	wrong, _ := e.codeLogin("victor", "Wrong-Password-000", "000000")
	r, l := e.codeLogin("victor", victorPass, "000000")
	if r.status != wrong.status || !bytes.Equal(r.body, wrong.body) || l.Session != "" || e.ev.count(events.WebLoginFail, ReasonTOTPInvalid) != 1 {
		t.Fatalf("a wrong code: %d %s, a wrong password: %d %s", r.status, r.body, wrong.status, wrong.body)
	}
	r, l = e.codeLogin("victor", victorPass, "")
	if r.status != http.StatusOK || l.Step != StepTOTP {
		t.Fatalf("no code: %d %s", r.status, r.body)
	}
	r, l = e.codeLogin("victor", victorPass, e.codeOf(victorSecret))
	if r.status != http.StatusOK || l.Step != "" || l.DirectoryPassword {
		t.Fatalf("both: %d %s", r.status, r.body)
	}
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK {
		t.Errorf("account: %d %s", r.status, r.body)
	}
	// An account without 2FA: the code is not asked for and changes nothing.
	if r, l = e.codeLogin("uma", umaPass, "123456"); r.status != http.StatusOK || l.Step != "" {
		t.Errorf("without 2FA: %d %s", r.status, r.body)
	}
}

// TestPortalEnrol_Window: a sign-in in the window opens a session that
// only connects 2FA, after the notice; the first code ends every session
// of the account; a window that closed ends the session.
func TestPortalEnrol_Window(t *testing.T) {
	t.Parallel()
	e, page := codesEnv(t, withPrivacy(newFakePrivacy(1)))
	page.window = true
	r, l := e.codeLogin("wendy", wendyDir, "")
	if r.status != http.StatusOK || l.Step != StepNotice || page.addr.String() != browserIP {
		t.Fatalf("sign-in: %d %s from %s", r.status, r.body, page.addr)
	}
	if r := e.page(l, "POST", "login/totp/start", struct{}{}); r.status != http.StatusForbidden {
		t.Fatalf("a secret before the notice: %d %s", r.status, r.body)
	}
	if r := e.page(l, "POST", "notice", NoticeAckRequest{Version: 1}); r.status != http.StatusOK {
		t.Fatalf("notice: %d %s", r.status, r.body)
	}
	for _, path := range []string{"account", "requests"} {
		if r := e.page(l, "GET", path, nil); r.status/100 == 2 {
			t.Errorf("%s before 2FA: %d %s", path, r.status, r.body)
		}
	}
	if r := e.page(l, "POST", "login/totp/confirm", CodeRequest{Code: "123456"}); r.status != http.StatusNotFound {
		t.Errorf("a code before the secret: %d %s", r.status, r.body)
	}
	r = e.page(l, "POST", "login/totp/start", struct{}{})
	var en Enrolment
	if err := json.Unmarshal(r.body, &en); err != nil || r.status != http.StatusOK || en.Account != "wendy" {
		t.Fatalf("start: %d %s", r.status, r.body)
	}
	secret, err := totp.DecodeSecret(en.Secret)
	if err != nil {
		t.Fatal(err)
	}
	if r := e.page(l, "POST", "login/totp/confirm", CodeRequest{Code: "000000"}); r.status != http.StatusForbidden || r.code() != "invalid_code" || page.users["k-wendy"].enrolled {
		t.Fatalf("a wrong code: %d %s", r.status, r.body)
	}
	_, other := e.codeLogin("wendy", wendyDir, "")
	if r := e.page(l, "POST", "login/totp/confirm", CodeRequest{Code: e.codeOf(secret)}); r.status != http.StatusNoContent || !page.users["k-wendy"].enrolled {
		t.Fatalf("the right code: %d %s", r.status, r.body)
	}
	if e.alive(l) || e.alive(other) {
		t.Error("a session outlived the connection of 2FA")
	}

	for _, step := range []string{"start", "confirm"} {
		e, page := codesEnv(t)
		page.window = true
		_, l := e.codeLogin("wendy", wendyDir, "")
		e.page(l, "POST", "login/totp/start", struct{}{})
		page.window = false
		if r := e.page(l, "POST", "login/totp/"+step, CodeRequest{Code: "123456"}); r.status != http.StatusUnauthorized || r.code() != "session_required" {
			t.Errorf("%s after the window: %d %s", step, r.status, r.body)
		}
		if e.alive(l) {
			t.Errorf("%s: the session outlived the window", step)
		}
	}
}
