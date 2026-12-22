package webapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/totp"
)

// systemEnv has a system people connect with a code.
func systemEnv(t *testing.T) (*env, *fakePortal) {
	t.Helper()
	e, page := pageEnv(t)
	page.system, page.paired = "messenger", map[string]bool{}
	return e, page
}

// systemOf signs the request for the code of system with k over a fresh
// challenge.
func (e *env) systemOf(l PortalLogin, k browserKey, system string) PortalSystemCodeRequest {
	e.t.Helper()
	ch := e.pageChallenge(l, "")
	return PortalSystemCodeRequest{System: system, Code: e.codeOf(victorSecret), ActionProof: ActionProof{Challenge: ch.Challenge,
		Signature: k.sign(e.t, PageActionMessage(ch.Challenge, SignSystem, system))}}
}

// TestSystems_Connect is TESTING 365 for the call of the page: a 2FA code
// and the signature of the browser make a code of a connection, and the
// person ends the connection.
func TestSystems_Connect(t *testing.T) {
	e, page := systemEnv(t)
	l := e.codedSignIn(testKey)
	e.clk.add(totp.Period)
	r := e.page(l, "POST", "systems/code", e.systemOf(l, testKey, "messenger"))
	var out PairingCode
	if r.status != http.StatusOK || json.Unmarshal(r.body, &out) != nil || out.Code != "FAKE-0001" || !out.Expires.Equal(e.clk.now().Add(10*time.Minute)) {
		t.Fatalf("the code: %d %s", r.status, r.body)
	}
	if got := r.header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control %q", got)
	}
	e.clk.add(totp.Period)
	if r := e.page(l, "POST", "systems/code", e.systemOf(l, testKey, "another")); r.status != http.StatusNotFound {
		t.Errorf("another system: %d %s", r.status, r.body)
	}
	if r := e.page(l, "POST", "systems/disconnect", PortalSystemRequest{System: "messenger"}); r.status != http.StatusNotFound {
		t.Errorf("not connected: %d %s", r.status, r.body)
	}
	page.paired["k-victor"] = true
	if r := e.page(PortalLogin{Session: l.Session, CSRF: "x"}, "POST", "systems/disconnect", PortalSystemRequest{System: "messenger"}); r.status != http.StatusForbidden || !page.paired["k-victor"] {
		t.Errorf("without the token of the session: %d %s", r.status, r.body)
	}
	if r := e.page(l, "POST", "systems/disconnect", PortalSystemRequest{System: "messenger"}); r.status != http.StatusNoContent || page.paired["k-victor"] {
		t.Errorf("disconnect: %d %s", r.status, r.body)
	}
}

// TestSystems_Refused is TESTING 359 for the connection of a system: no
// code without the signature of the browser over exactly this system, from
// another address, with a wrong 2FA code or without 2FA.
func TestSystems_Refused(t *testing.T) {
	e, page := systemEnv(t)
	l := e.codedSignIn(testKey)
	plain := e.codedSignIn(browserKey{})
	e.clk.add(totp.Period)
	refused := func(what string, r resp, status int, code string) {
		t.Helper()
		if r.status != status || r.code() != code {
			t.Errorf("%s: %d %s", what, r.status, r.body)
		}
		if page.codes != 0 {
			t.Fatalf("%s: a code was made", what)
		}
	}
	unsigned := PortalSystemCodeRequest{System: "messenger", Code: e.codeOf(victorSecret)}
	refused("a browser without a key", e.page(plain, "POST", "systems/code", unsigned), http.StatusConflict, ReasonNoSessionKey)
	refused("no signature", e.page(l, "POST", "systems/code", unsigned), http.StatusForbidden, "action_unsigned")
	refused("another address", e.pageFrom(l, "203.0.113.200", "POST", "systems/code", e.systemOf(l, testKey, "messenger")), http.StatusConflict, EndAddressChanged)
	wrong := e.systemOf(l, testKey, "messenger")
	wrong.Code = strings.Repeat("0", totp.Digits)
	refused("a wrong 2FA code", e.page(l, "POST", "systems/code", wrong), http.StatusForbidden, "invalid_code")
	uma := e.keySignIn("uma", umaPass, testKey, "")
	refused("without 2FA", e.page(uma, "POST", "systems/code", e.systemOf(uma, testKey, "messenger")), http.StatusForbidden, "no_totp")
	half := e.keySignIn("victor", victorPass, testKey, "")
	for _, path := range []string{"systems/code", "systems/disconnect"} {
		refused("before the code "+path, e.page(half, "POST", path, struct{}{}), http.StatusForbidden, "wrong_step")
	}
	// The signature for one system does not carry another.
	other := e.systemOf(l, testKey, "another")
	other.System = "messenger"
	refused("the signature of another system", e.page(l, "POST", "systems/code", other), http.StatusUnauthorized, "session_required")
}
