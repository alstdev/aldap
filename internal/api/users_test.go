package api

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestUsers_ListShow(t *testing.T) {
	e, v := newVaultEnv(t)
	if w := e.do("GET", "/v1/users", tokAdmin, ""); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("empty list: %d %s", w.Code, w.Body.String())
	}
	v.users = []User{{Account: "alice", Key: "k1", DN: "CN=Alice,DC=example,DC=org", Profiles: []string{"app"}, Access: AccessOK, OwnPassword: true}}
	w := e.do("GET", "/v1/users", tokAdmin, "")
	if us := decode[[]User](t, w); w.Code != http.StatusOK || len(us) != 1 || us[0].Account != "alice" || !us[0].OwnPassword {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/users/alice", tokAdmin, ""); w.Code != http.StatusOK || decode[User](t, w).Key != "k1" {
		t.Fatalf("show: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/users/nobody", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown: %d", w.Code)
	}
	if w := e.do("GET", "/v1/users/"+strings.Repeat("a", 513), tokAdmin, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("long account: %d", w.Code)
	}
	if w := e.do("GET", "/v1/users/%20", tokAdmin, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("blank account: %d", w.Code)
	}
}

func TestUsers_LinkAndTOTPReset(t *testing.T) {
	e, v := newVaultEnv(t)
	v.users = []User{{Account: "alice", Key: "k1"}}
	w := e.do("POST", "/v1/users/alice/link", tokAdmin, "")
	l := decode[UserLink](t, w)
	if w.Code != http.StatusCreated || l.Code != "0123-4567-89AB" || l.Account != "alice" || v.lastBy != "t-"+ScopeAdmin {
		t.Fatalf("link: %d %s by %q", w.Code, w.Body.String(), v.lastBy)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("Cache-Control = %q", cc)
	}
	if w := e.do("POST", "/v1/users/nobody/link", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("link of an unknown account: %d", w.Code)
	}
	if w := e.do("POST", "/v1/users/%20/link", tokAdmin, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("link of a blank account: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/users/alice/totp", tokAdmin, ""); w.Code != http.StatusNoContent || len(v.reset) != 1 {
		t.Fatalf("reset: %d %v", w.Code, v.reset)
	}
	if w := e.do("DELETE", "/v1/users/nobody/totp", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("reset of an unknown account: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/users/%20/totp", tokAdmin, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("reset of a blank account: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/users/alice/password", tokAdmin, ""); w.Code != http.StatusNoContent || len(v.reset) != 2 || v.reset[1] != "password:alice" || v.lastBy != "t-"+ScopeAdmin {
		t.Fatalf("removal of the own password: %d %v by %q", w.Code, v.reset, v.lastBy)
	}
	if w := e.do("DELETE", "/v1/users/nobody/password", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("removal for an unknown account: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/users/%20/password", tokAdmin, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("removal for a blank account: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/users/alice/link", tokAdmin, ""); w.Code != http.StatusNoContent || len(v.revoked) != 1 || v.revoked[0] != "alice" {
		t.Fatalf("revoke: %d %v", w.Code, v.revoked)
	}
	if w := e.do("DELETE", "/v1/users/nobody/link", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("revoke of an unknown account: %d", w.Code)
	}
}

// TestUsers_TOTPLink: the link for connecting 2FA is created and canceled
// as the link for a password, under its own purpose.
func TestUsers_TOTPLink(t *testing.T) {
	e, v := newVaultEnv(t)
	v.users = []User{{Account: "alice", Key: "k1"}}
	w := e.do("POST", "/v1/users/alice/totp-link", tokAdmin, "")
	if l := decode[UserLink](t, w); w.Code != http.StatusCreated || l.Code == "" || l.Account != "alice" || l.Purpose != "totp" || v.lastBy != "t-"+ScopeAdmin {
		t.Fatalf("link: %d %s by %q", w.Code, w.Body.String(), v.lastBy)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	for _, method := range []string{"POST", "DELETE"} {
		if w := e.do(method, "/v1/users/nobody/totp-link", tokAdmin, ""); w.Code != http.StatusNotFound {
			t.Errorf("%s of an unknown account: %d", method, w.Code)
		}
		if w := e.do(method, "/v1/users/%20/totp-link", tokAdmin, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s of a blank account: %d", method, w.Code)
		}
	}
	if w := e.do("DELETE", "/v1/users/alice/totp-link", tokAdmin, ""); w.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", w.Code, w.Body.String())
	}
}

// TestUsers_Refusals: every call needs the admin scope, a store and the
// vault mode.
func TestUsers_Refusals(t *testing.T) {
	calls := []struct{ method, path string }{
		{"GET", "/v1/users"}, {"GET", "/v1/users/alice"}, {"POST", "/v1/users/alice/link"}, {"DELETE", "/v1/users/alice/link"}, {"DELETE", "/v1/users/alice/totp"},
		{"POST", "/v1/users/alice/totp-link"}, {"DELETE", "/v1/users/alice/totp-link"},
		{"GET", "/v1/users/alice/app-passwords"}, {"DELETE", "/v1/users/alice/app-passwords"}, {"DELETE", "/v1/users/alice/app-passwords/mail"},
	}
	e, v := newVaultEnv(t)
	v.users = []User{{Account: "alice"}}
	for _, c := range calls {
		for _, tok := range []string{tokLocksW, tokLocksR, tokStatus} {
			if w := e.do(c.method, c.path, tok, ""); w.Code != http.StatusForbidden {
				t.Errorf("%s %s with %s: %d", c.method, c.path, tok, w.Code)
			}
		}
		if w := e.do(c.method, c.path, "", ""); w.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without a token: %d", c.method, c.path, w.Code)
		}
	}
	for name, tc := range map[string]struct {
		err  error
		code int
		body string
	}{
		"proxy mode":   {ErrNotVault, http.StatusNotFound, "not_vault"},
		"store locked": {ErrStoreLocked, http.StatusServiceUnavailable, "store_locked"},
		"ambiguous":    {fmt.Errorf("account: %w", ErrAmbiguous), http.StatusConflict, "ambiguous"},
		"bad request":  {fmt.Errorf("%w: no local profile", ErrBadRequest), http.StatusBadRequest, "bad_request"},
	} {
		v.userErr = tc.err
		for _, c := range calls {
			if w := e.do(c.method, c.path, tokAdmin, ""); w.Code != tc.code || !strings.Contains(w.Body.String(), tc.body) {
				t.Errorf("%s: %s %s: %d %s", name, c.method, c.path, w.Code, w.Body.String())
			}
		}
	}
	// Without [store] there is nothing to ask.
	e.s.o.Vault = nil
	for _, c := range calls {
		if w := e.do(c.method, c.path, tokAdmin, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "no_store") {
			t.Errorf("no store: %s %s: %d %s", c.method, c.path, w.Code, w.Body.String())
		}
	}
}

// TestStage25f_LinkForPanelRole_Forbidden: a client of the API (aldapctl,
// a token of the scope admin) has no role in the panel, so the link for an
// account with one is refused with 403 (SPEC §18.5, scenario 153).
func TestStage25f_LinkForPanelRole_Forbidden(t *testing.T) {
	e, v := newVaultEnv(t)
	v.users = []User{{Account: "alice", Key: "k1"}, {Account: "olga", Key: "k2"}}
	v.panelRoles = map[string]bool{"olga": true}
	w := e.do("POST", "/v1/users/olga/link", tokAdmin, "")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"forbidden"`) || strings.Contains(w.Body.String(), "0123-4567-89AB") {
		t.Fatalf("link for an account with an admin panel role: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("POST", "/v1/users/alice/link", tokAdmin, ""); w.Code != http.StatusCreated {
		t.Fatalf("link for an account without an admin panel role: %d %s", w.Code, w.Body.String())
	}
}

// TESTING 218 (API): the passwords of applications of an account are
// listed without a password or a hash and revoked one by one or all.
func TestUsers_AppPasswords(t *testing.T) {
	e, v := newVaultEnv(t)
	v.users = []User{{Account: "alice", Key: "k1"}, {Account: "bob", Key: "k2"}}
	set := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	v.apps = map[string][]UserAppPassword{"alice": {
		{Profile: "chat", Title: "Chat", Kind: "own", Set: set, Unused: true},
		{Profile: "mail", Title: "Mail", Kind: "generated", Set: set, Last: &set}}}
	w := e.do("GET", "/v1/users/alice/app-passwords", tokAdmin, "")
	if list := decode[[]UserAppPassword](t, w); w.Code != http.StatusOK || len(list) != 2 || list[1].Last == nil || !list[0].Unused {
		t.Fatalf("list: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/users/bob/app-passwords", tokAdmin, ""); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != "[]" {
		t.Fatalf("empty list: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("DELETE", "/v1/users/alice/app-passwords/mail", tokAdmin, ""); w.Code != http.StatusNoContent || len(v.apps["alice"]) != 1 || v.lastBy != "t-"+ScopeAdmin {
		t.Fatalf("revoke one: %d %v by %q", w.Code, v.apps["alice"], v.lastBy)
	}
	if w := e.do("DELETE", "/v1/users/alice/app-passwords/mail", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("revoke one twice: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/users/alice/app-passwords/"+strings.Repeat("p", 129), tokAdmin, ""); w.Code != http.StatusBadRequest {
		t.Fatalf("long profile: %d", w.Code)
	}
	w = e.do("DELETE", "/v1/users/alice/app-passwords", tokAdmin, "")
	if r := decode[AppPasswordsRevoked](t, w); w.Code != http.StatusOK || r.Revoked != 1 || len(v.apps["alice"]) != 0 {
		t.Fatalf("revoke all: %d %s", w.Code, w.Body.String())
	}
	w = e.do("DELETE", "/v1/users/alice/app-passwords", tokAdmin, "")
	if r := decode[AppPasswordsRevoked](t, w); w.Code != http.StatusOK || r.Revoked != 0 {
		t.Fatalf("revoke all without any: %d %s", w.Code, w.Body.String())
	}
	if w := e.do("GET", "/v1/users/nobody/app-passwords", tokAdmin, ""); w.Code != http.StatusNotFound {
		t.Fatalf("unknown account: %d", w.Code)
	}
}
