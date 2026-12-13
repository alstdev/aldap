package webapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/totp"
)

// selfEnv is a user page in server.mode = standalone: the calls of the own
// directory exist; the changes of the own entry reach only the Portal.
func selfEnv(t *testing.T) (*env, *fakePortal) {
	t.Helper()
	return pageEnv(t, func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		o.Mode, o.Own = "standalone", unreachableOwn{}
	})
}

// field returns the name of the refused value of an answer.
func (r resp) field() string {
	var e dirFieldError
	_ = json.Unmarshal(r.body, &e)
	return e.Field
}

// TestPortalSelf_NotStandalone: in proxy and vault the changes of the own
// entry do not exist, whoever calls; no password is checked.
func TestPortalSelf_NotStandalone(t *testing.T) {
	e, page := pageEnv(t)
	page.keys = true
	l := e.signIn("uma", umaPass)
	checks := page.checks
	for _, k := range portalSelfRoutes {
		path := strings.TrimPrefix(strings.TrimPrefix(k, "POST "), portalPrefix)
		if r := e.page(l, "POST", path, map[string]any{"password": umaPass, "key": "SHA256:a", "fingerprint": "SHA256:a",
			"fields": map[string][]string{fakeFieldRoom: {"214"}}}); r.status != http.StatusNotFound {
			t.Errorf("%s: %d %s", k, r.status, r.body)
		}
	}
	if page.checks != checks || len(page.users["k-uma"].sshKeys) != 0 || page.users["k-uma"].fields != nil {
		t.Error("a change of the own entry reached the user page outside standalone")
	}
}

// TestPortalSelf_Keys: a key is added and removed with the current
// password and the code; a wrong password and a wrong code read the same,
// a refused key does not use the code up, and the keys exist only with
// self_service_keys.
func TestPortalSelf_Keys(t *testing.T) {
	e, page := selfEnv(t)
	uma, victor := page.users["k-uma"], page.users["k-victor"]
	l := e.signIn("uma", umaPass)
	add := func(l PortalLogin, key, password, code string) resp {
		return e.page(l, "POST", "keys", PortalKeyRequest{Key: key, Password: password, Code: code})
	}
	remove := func(l PortalLogin, fp, password, code string) resp {
		return e.page(l, "POST", "keys/remove", PortalKeyRemoveRequest{Fingerprint: fp, Password: password, Code: code})
	}
	if r := add(l, "SHA256:a", umaPass, ""); r.status != http.StatusNotFound {
		t.Fatalf("without self_service_keys: %d %s", r.status, r.body)
	}
	page.keys = true
	wrong := add(l, "SHA256:a", "Not-the-Password-0", "")
	if wrong.status != http.StatusForbidden || wrong.code() != ReasonInvalid {
		t.Fatalf("a wrong password: %d %s", wrong.status, wrong.body)
	}
	if r := add(l, "bad", umaPass, ""); r.status != http.StatusBadRequest || r.code() != "invalid" || r.field() != "sshPublicKey" {
		t.Fatalf("a refused key: %d %s", r.status, r.body)
	}
	if r := add(l, "SHA256:a", umaPass, ""); r.status != http.StatusNoContent || !slices.Equal(uma.sshKeys, []string{"SHA256:a"}) {
		t.Fatalf("adding: %d %s", r.status, r.body)
	}
	if r := add(l, "SHA256:a", umaPass, ""); r.status != http.StatusConflict || r.code() != "exists" || r.field() != "sshPublicKey" {
		t.Fatalf("the same key again: %d %s", r.status, r.body)
	}
	if r := remove(l, "SHA256:none", umaPass, ""); r.status != http.StatusNotFound {
		t.Fatalf("an unknown key: %d %s", r.status, r.body)
	}
	if r := remove(l, "SHA256:a", umaPass, ""); r.status != http.StatusNoContent || len(uma.sshKeys) != 0 {
		t.Fatalf("removing: %d %s", r.status, r.body)
	}
	v := e.userSession(victor, "")
	if r := add(v, "SHA256:v", victorPass, "000000"); r.status != http.StatusForbidden || !bytes.Equal(r.body, wrong.body) {
		t.Fatalf("a wrong code reads as a wrong password: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	code := e.codeOf(victorSecret)
	if r := add(v, "bad", victorPass, code); r.status != http.StatusBadRequest {
		t.Fatalf("a refused key with a code: %d %s", r.status, r.body)
	}
	if r := add(v, "SHA256:v", victorPass, code); r.status != http.StatusNoContent || len(victor.sshKeys) != 1 {
		t.Fatalf("the code of a refused key is used: %d %s", r.status, r.body)
	}
	if r := remove(v, "SHA256:v", victorPass, code); r.status != http.StatusForbidden || len(victor.sshKeys) != 1 {
		t.Fatalf("a used code again: %d %s", r.status, r.body)
	}
	out, err := json.Marshal(e.ev.all())
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{umaPass, victorPass, code, "Not-the-Password-0"} {
		if bytes.Contains(out, []byte(secret)) {
			t.Errorf("an event carries a secret of the call")
		}
	}
}

// TestPortalSelf_Details: the fields are changed with the current password;
// a field the person does not change is named, a stale form is refused.
func TestPortalSelf_Details(t *testing.T) {
	e, page := selfEnv(t)
	uma := page.users["k-uma"]
	l := e.signIn("uma", umaPass)
	save := func(fields map[string][]string, version *int64, password string) resp {
		return e.page(l, "POST", "details", PortalDetailsRequest{Fields: fields, Version: version, Password: password})
	}
	zero := int64(0)
	if r := save(map[string][]string{fakeFieldRoom: {"214"}}, &zero, "Not-the-Password-0"); r.status != http.StatusForbidden || uma.fields != nil {
		t.Fatalf("a wrong password: %d %s", r.status, r.body)
	}
	if r := save(map[string][]string{fakeFieldRoom: {"214"}, "title": {"Boss"}}, &zero, umaPass); r.status != http.StatusBadRequest || r.field() != "title" || uma.fields != nil {
		t.Fatalf("a field the person does not change: %d %s", r.status, r.body)
	}
	if r := save(map[string][]string{fakeFieldRoom: {"214"}}, &zero, umaPass); r.status != http.StatusNoContent || !slices.Equal(uma.fields[fakeFieldRoom], []string{"214"}) {
		t.Fatalf("saving: %d %s", r.status, r.body)
	}
	if r := save(map[string][]string{fakeFieldRoom: {"215"}}, &zero, umaPass); r.status != http.StatusConflict || r.code() != "changed" {
		t.Fatalf("a stale form: %d %s", r.status, r.body)
	}
	if r := e.page(PortalLogin{}, "POST", "details", PortalDetailsRequest{Password: umaPass}); r.status != http.StatusUnauthorized {
		t.Fatalf("without a session: %d %s", r.status, r.body)
	}
}

// TestPortalSelf_Guesses: guesses of the password in a change of the own
// entry count as failed sign-ins: they lock the account and end its
// sessions.
func TestPortalSelf_Guesses(t *testing.T) {
	e, page := selfEnv(t)
	page.keys = true
	l := e.signIn("uma", umaPass)
	for i := 0; i < e.rl.Account.MaxFailures; i++ {
		e.page(l, "POST", "keys", PortalKeyRequest{Key: "SHA256:a", Password: "Not-the-Password-0"})
	}
	if e.alive(l) {
		t.Error("a locked account kept its session")
	}
	l = e.userSession(page.users["k-uma"], "")
	if r := e.page(l, "POST", "keys", PortalKeyRequest{Key: "SHA256:a", Password: umaPass}); r.status != http.StatusForbidden || len(page.users["k-uma"].sshKeys) != 0 {
		t.Fatalf("a change while locked: %d %s", r.status, r.body)
	}
}
