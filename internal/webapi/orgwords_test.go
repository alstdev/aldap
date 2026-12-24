package webapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"aldap/internal/vault"
)

// TestPortal_OrgWords: the words of the person a new password must not
// contain come only to that person — after a right pair of a link, in the
// step of a new password and with the account — and a refusal names the
// words found, not the password (SPEC §42.13).
func TestPortal_OrgWords(t *testing.T) {
	e, page := pageEnv(t, withLimits(4, 50))
	page.words = []string{"person"}
	page.users["k-uma"].link = linkCode
	words := func(name string, r resp, status int) []string {
		t.Helper()
		var out struct {
			Words []string `json:"words"`
		}
		if err := json.Unmarshal(r.body, &out); err != nil || r.status != status {
			t.Fatalf("%s: %d %s", name, r.status, r.body)
		}
		return out.Words
	}
	check := func(link string) resp {
		return e.page(PortalLogin{}, "POST", "link/check", LinkCheckRequest{Username: "uma", Link: link})
	}
	if r := check("ZZZZ-ZZZZ-ZZZZ"); r.status != http.StatusForbidden || bytes.Contains(r.body, []byte("person")) {
		t.Fatalf("a wrong pair: %d %s", r.status, r.body)
	}
	if got := words("link/check", check(linkCode), http.StatusOK); !slices.Equal(got, page.words) {
		t.Errorf("link/check: %q", got)
	}
	first := e.signIn("wendy", wendyDir)
	if first.Step != StepSetPassword || !slices.Equal(first.Words, page.words) {
		t.Errorf("sign-in to the step %q: %q", first.Step, first.Words)
	}
	if got := words("session", e.page(first, "GET", "session", nil), http.StatusOK); !slices.Equal(got, page.words) {
		t.Errorf("session: %q", got)
	}
	user := e.userSession(page.users["k-victor"], "")
	if got := words("session of a signed-in person", e.page(user, "GET", "session", nil), http.StatusOK); got != nil {
		t.Errorf("a session past the step has words: %q", got)
	}
	if got := words("account", e.page(user, "GET", "account", nil), http.StatusOK); !slices.Equal(got, page.words) {
		t.Errorf("account: %q", got)
	}

	const password = "S3CR3T-My-Harbor-Password-9"
	r := e.page(first, "POST", "password/set", SetPasswordRequest{Current: wendyDir, Password: password})
	var refusal PolicyRefusal
	if err := json.Unmarshal(r.body, &refusal); err != nil || r.status != http.StatusBadRequest || refusal.Code != "policy" ||
		!slices.Equal(refusal.Rules, []vault.Rule{vault.RuleOrgWords}) || !slices.Equal(refusal.Words, []string{fakeOrgWord}) || bytes.Contains(r.body, []byte(password)) {
		t.Fatalf("refusal: %d %s", r.status, r.body)
	}
}
