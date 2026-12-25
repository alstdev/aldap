package webapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"aldap/internal/events"
	"aldap/internal/totp"
)

// TestStage38d_NeighborCodeCountsNowhere is TESTING.md 471: on every step of
// the page and of the console that takes a 2FA code the right code of the
// next 30 seconds gets the answer of a wrong one, has its own reason in the
// event and locks nobody; as many random codes lock the account.
func TestStage38d_NeighborCodeCountsNowhere(t *testing.T) {
	t.Parallel()
	next := func(e *env, secret []byte) string { return totp.Code(secret, totp.Step(e.clk.now())+1) }
	secretOf := func(t *testing.T, r resp) []byte {
		t.Helper()
		var en Enrolment
		if err := json.Unmarshal(r.body, &en); err != nil || r.status != http.StatusOK {
			t.Fatalf("start: %d %s (%v)", r.status, r.body, err)
		}
		secret, err := totp.DecodeSecret(en.Secret)
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	// Each opens its step and returns the call and the secret of its code.
	places := map[string]func(t *testing.T) (*env, func(code string) resp, []byte){
		"page, code after the password": func(t *testing.T) (*env, func(string) resp, []byte) {
			t.Helper()
			e, _ := pageEnv(t)
			l := e.signIn("victor", victorPass)
			return e, func(code string) resp { return e.page(l, "POST", "login/code", CodeRequest{Code: code}) }, victorSecret
		},
		"page, change of the password": func(t *testing.T) (*env, func(string) resp, []byte) {
			t.Helper()
			e, _ := pageEnv(t)
			l := e.userCode(e.signIn("victor", victorPass))
			return e, func(code string) resp {
				return e.page(l, "POST", "password/change", ChangePasswordRequest{Current: victorPass, Code: code, Password: newPass})
			}, victorSecret
		},
		"page, link for 2FA": func(t *testing.T) (*env, func(string) resp, []byte) {
			t.Helper()
			e, _, _ := appLinkEnv(t)
			secret := secretOf(t, e.page(PortalLogin{}, "POST", "totp-link/start", TOTPLinkStartRequest{Username: "wendy", Link: linkCode, Password: wendyDir}))
			return e, func(code string) resp {
				return e.page(PortalLogin{}, "POST", "totp-link/confirm", TOTPLinkConfirmRequest{Username: "wendy", Link: linkCode, Code: code})
			}, secret
		},
		"console, fresh code": func(t *testing.T) (*env, func(string) resp, []byte) {
			t.Helper()
			e, dir := dirEnv(t)
			l := e.sessionOf(dir.admins["k-alice"])
			return e, func(code string) resp { return e.as(l, "POST", "step-up", StepUpRequest{Code: code}) }, aliceSecret
		},
		"console, emergency administrator": func(t *testing.T) (*env, func(string) resp, []byte) {
			t.Helper()
			e := newEnv(t)
			l := e.login()
			e.clk.add(totp.Period)
			return e, func(code string) resp { return e.as(l, "POST", "step-up", StepUpRequest{Code: code}) }, rescueSecret
		},
	}
	for name, open := range places {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e, call, secret := open(t)
			tries := e.rl.Account.MaxFailures + 2
			_, wrongCall, _ := open(t)
			wrong := wrongCall("000000")
			for range tries {
				if r := call(next(e, secret)); r.status != wrong.status || r.code() != wrong.code() || string(r.body) != string(wrong.body) {
					t.Fatalf("%d %s, want the answer of a wrong code: %d %s", r.status, r.body, wrong.status, wrong.body)
				}
			}
			if n := e.ev.count(events.WebLoginFail, ReasonTOTPNeighbor); n != tries {
				t.Errorf("%d events with the reason of a neighboring code, want %d", n, tries)
			}
			if n := e.ev.count(events.WebBlocked, ""); n != 0 {
				t.Fatalf("neighboring codes locked: %d", n)
			}
			for range tries {
				call("000000")
			}
			if n := e.ev.count(events.WebBlocked, ""); n == 0 {
				t.Error("random codes lock nobody")
			}
		})
	}
}
