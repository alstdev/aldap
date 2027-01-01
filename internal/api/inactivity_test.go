package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// tokInactivity is a token of an external notification system with the
// scope inactivity:read, from the network of the test requests.
const tokInactivity = "S3CR3T-inactive-0123456789abcdef0123456"

// fakeInactivity answers /v1/inactivity and the return of access and
// remembers the last calls.
type fakeInactivity struct {
	mu      sync.Mutex
	last    InactivityQuery
	err     error
	restore []string
}

func (f *fakeInactivity) Inactivity(_ context.Context, q InactivityQuery) (InactivityList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = q
	date := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	return InactivityList{On: true, Soon: 1, Entries: []InactiveEntry{{Account: "alice.adams", Kind: InactiveKindAccount, State: InactiveSoon, Date: &date}}}, f.err
}

func (f *fakeInactivity) InactivityRestore(_ context.Context, account, profile, by, source string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch account {
	case "nobody":
		return fmt.Errorf("account nobody: %w", ErrNotFound)
	case "carol.clark":
		return fmt.Errorf("carol.clark has a role in the admin panel: %w", ErrForbidden)
	}
	f.restore = append(f.restore, strings.Join([]string{account, profile, by, source}, "|"))
	return nil
}

func withInactivityToken(a *config.API) {
	a.Tokens = append(a.Tokens, config.APIToken{Name: "notify", Token: secret.Inline(tokInactivity), Scopes: []string{ScopeInactivityRead},
		AllowCIDRs: []string{"192.0.2.0/24"}})
}

// TestInactivity_Query (SPEC §34.3): the scopes admin and inactivity:read
// read the list; the filter reaches the core as given; an invalid
// filter, another scope and a server.mode without the lock are refused.
func TestInactivity_Query(t *testing.T) {
	e := newEnv(t, withInactivityToken)
	if w := e.do("GET", "/v1/inactivity", tokAdmin, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "not_vault") {
		t.Fatalf("without the lock: %d %s", w.Code, w.Body.String())
	}
	f := &fakeInactivity{}
	e.s.o.Inactivity = f
	week := 168 * time.Hour
	tests := []struct {
		name  string
		query string
		code  int
		want  InactivityQuery
	}{
		{"empty", "", http.StatusOK, InactivityQuery{}},
		{"account", "account=+alice.adams+&kind=account", http.StatusOK, InactivityQuery{Account: "alice.adams", Kind: InactiveKindAccount}},
		{"app", "within=168h&kind=app&state=inactive_locked&profile=wiki", http.StatusOK,
			InactivityQuery{Kind: InactiveKindApp, State: InactiveLocked, Profile: "wiki", Within: &week}},
		{"within_zero", "within=0s&state=inactive_soon", http.StatusOK, InactivityQuery{State: InactiveSoon, Within: new(time.Duration)}},
		{"kind", "kind=main", http.StatusBadRequest, InactivityQuery{}},
		{"state", "state=locked", http.StatusBadRequest, InactivityQuery{}},
		{"negative", "within=-1h", http.StatusBadRequest, InactivityQuery{}},
		{"too_long", "within=87601h", http.StatusBadRequest, InactivityQuery{}},
		{"words", "within=soon", http.StatusBadRequest, InactivityQuery{}},
		{"long_account", "account=" + strings.Repeat("a", 257), http.StatusBadRequest, InactivityQuery{}},
		{"long_profile", "profile=" + strings.Repeat("a", 257), http.StatusBadRequest, InactivityQuery{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, tok := range []string{tokAdmin, tokInactivity} {
				f.last = InactivityQuery{Account: "-"}
				w := e.do("GET", "/v1/inactivity?"+tc.query, tok, "")
				if w.Code != tc.code {
					t.Fatalf("%d %s", w.Code, w.Body.String())
				}
				if tc.code != http.StatusOK {
					if f.last.Account != "-" {
						t.Fatalf("a refused query reached the core: %+v", f.last)
					}
					continue
				}
				got := decode[InactivityList](t, w)
				if !got.On || got.Soon != 1 || len(got.Entries) != 1 || got.Entries[0].Date == nil {
					t.Fatalf("answer: %s", w.Body.String())
				}
				l, want := f.last, tc.want
				if l.Account != want.Account || l.Kind != want.Kind || l.State != want.State || l.Profile != want.Profile ||
					(l.Within == nil) != (want.Within == nil) || (l.Within != nil && *l.Within != *want.Within) {
					t.Fatalf("query %+v, want %+v", l, want)
				}
			}
		})
	}
	for _, tok := range []string{tokLocksW, tokLocksR, tokStatus, tokEvents} {
		if w := e.do("GET", "/v1/inactivity", tok, ""); w.Code != http.StatusForbidden {
			t.Errorf("with %s: %d", tok, w.Code)
		}
	}
	if w := e.do("GET", "/v1/inactivity", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", w.Code)
	}
	// The token of the notification system reads the list only.
	if w := e.do("POST", "/v1/users/alice.adams/restore-access", tokInactivity, `{}`); w.Code != http.StatusForbidden {
		t.Errorf("inactivity:read restores: %d", w.Code)
	}
	f.err = ErrStoreLocked
	if w := e.do("GET", "/v1/inactivity", tokAdmin, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("locked: %d %s", w.Code, w.Body.String())
	}
	f.err = ErrUnavailable
	if w := e.do("GET", "/v1/inactivity", tokAdmin, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("copies not current: %d %s", w.Code, w.Body.String())
	}
}

// TestInactivity_TokenNeedsNetwork: a token with inactivity:read without
// allow_cidrs is refused by the configuration (SPEC §34.3).
func TestInactivity_TokenNeedsNetwork(t *testing.T) {
	a := apiConfig()
	a.Tokens = append(a.Tokens, config.APIToken{Name: "notify", Token: secret.Inline(tokInactivity), Scopes: []string{ScopeInactivityRead}})
	if err := a.Validate(); err == nil || !strings.Contains(err.Error(), "allow_cidrs") {
		t.Fatalf("Validate = %v", err)
	}
}

// TestInactivity_Restore (SPEC §34.4): the scope admin gives an account
// or its access to an application back; who and where reach the core;
// an account not locked is 404, an account the caller may not restore
// 403, and a body that is not valid never reaches the core.
func TestInactivity_Restore(t *testing.T) {
	e := newEnv(t, nil)
	if w := e.do("POST", "/v1/users/alice.adams/restore-access", tokAdmin, `{}`); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "not_vault") {
		t.Fatalf("without the lock: %d %s", w.Code, w.Body.String())
	}
	f := &fakeInactivity{}
	e.s.o.Inactivity = f
	for _, tc := range []struct {
		name, path, body string
		code             int
		want             string
	}{
		{"account", "/v1/users/alice.adams/restore-access", `{}`, http.StatusNoContent, "alice.adams||t-admin|api"},
		{"app", "/v1/users/alice.adams/restore-access", `{"profile":"wiki"}`, http.StatusNoContent, "alice.adams|wiki|t-admin|api"},
		{"not_locked", "/v1/users/nobody/restore-access", `{}`, http.StatusNotFound, ""},
		{"role", "/v1/users/carol.clark/restore-access", `{}`, http.StatusForbidden, ""},
		{"unknown_field", "/v1/users/alice.adams/restore-access", `{"account":"bob"}`, http.StatusBadRequest, ""},
		{"long_profile", "/v1/users/alice.adams/restore-access", `{"profile":"` + strings.Repeat("a", 257) + `"}`, http.StatusBadRequest, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.restore = nil
			w := e.do("POST", tc.path, tokAdmin, tc.body)
			if w.Code != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			got := strings.Join(f.restore, ";")
			if got != tc.want {
				t.Fatalf("core got %q, want %q", got, tc.want)
			}
		})
	}
	for _, tok := range []string{tokLocksW, tokLocksR, tokStatus} {
		if w := e.do("POST", "/v1/users/alice.adams/restore-access", tok, `{}`); w.Code != http.StatusForbidden {
			t.Errorf("with %s: %d", tok, w.Code)
		}
	}
}
