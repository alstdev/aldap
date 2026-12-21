package webapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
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
