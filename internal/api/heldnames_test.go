package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeNames is the controller of the accounts that wait.
type fakeNames struct {
	err   error
	calls []string
}

func (f *fakeNames) HeldNames() ([]HeldName, error) {
	return []HeldName{{Account: "jdoe", Key: "k2", DN: "CN=jdoe,DC=example,DC=org", Upstream: "corp", Since: time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC),
		Former: []FormerEntry{{Key: "k1", Blocked: true, Reason: "left", TOTP: true}}}}, f.err
}

func (f *fakeNames) DecideNames(_ context.Context, d NameDecision, by, source string) (NamesDecided, error) {
	f.calls = append(f.calls, fmt.Sprintf("%s %v %s %s", d.As, d.Names, by, source))
	return NamesDecided{As: d.As, Decided: []NameDecided{{Account: "jdoe", Key: "k2", Former: "k1"}}, Waiting: []string{}, Links: []string{"k2"}}, f.err
}

// TestHeldNames_Routes is TESTING 680: the list and the decision are for the
// scope admin alone, and a request that says nothing clear changes nothing.
func TestHeldNames_Routes(t *testing.T) {
	t.Parallel()
	const good = `{"as":"same","names":[{"key":"k2","former":"k1"}]}`
	many := `{"as":"other","names":[` + strings.Repeat(`{"key":"k"},`, maxNames) + `{"key":"k"}]}`
	for _, tc := range []struct {
		name, method, token, body string
		err                       error
		none                      bool
		want                      int
		code                      string
		call                      string
	}{
		{"list", "GET", tokenOf[ScopeAdmin], "", nil, false, http.StatusOK, "", ""},
		{"list, no right", "GET", tokenOf[ScopeStatusRead], "", nil, false, http.StatusForbidden, "", ""},
		{"list, locks right", "GET", tokenOf[ScopeLocksWrite], "", nil, false, http.StatusForbidden, "", ""},
		{"list, no token", "GET", "", "", nil, false, http.StatusUnauthorized, "", ""},
		{"list, locked", "GET", tokenOf[ScopeAdmin], "", ErrStoreLocked, false, http.StatusServiceUnavailable, "store_locked", ""},
		{"list, no store", "GET", tokenOf[ScopeAdmin], "", nil, true, http.StatusNotFound, "no_store", ""},
		{"same", "POST", tokenOf[ScopeAdmin], good, nil, false, http.StatusOK, "", "same [{k2 k1}] t-admin api"},
		{"other, every entry", "POST", tokenOf[ScopeAdmin], `{"as":"other","names":[{"key":"k2"}]}`, nil, false, http.StatusOK, "", "other [{k2 }] t-admin api"},
		{"no right", "POST", tokenOf[ScopeLocksWrite], good, nil, false, http.StatusForbidden, "", ""},
		{"no store", "POST", tokenOf[ScopeAdmin], good, nil, true, http.StatusNotFound, "no_store", ""},
		{"decided by another", "POST", tokenOf[ScopeAdmin], good, ErrNotWaiting, false, http.StatusNotFound, "not_held", "same [{k2 k1}] t-admin api"},
		{"locked", "POST", tokenOf[ScopeAdmin], good, ErrStoreLocked, false, http.StatusServiceUnavailable, "store_locked", "same [{k2 k1}] t-admin api"},
		{"a broken store", "POST", tokenOf[ScopeAdmin], good, errors.New("page 7"), false, http.StatusInternalServerError, "internal", "same [{k2 k1}] t-admin api"},
		{"neither", "POST", tokenOf[ScopeAdmin], `{"as":"both","names":[{"key":"k2"}]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"no answer", "POST", tokenOf[ScopeAdmin], `{"names":[{"key":"k2"}]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"nobody", "POST", tokenOf[ScopeAdmin], `{"as":"same","names":[]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"no key", "POST", tokenOf[ScopeAdmin], `{"as":"same","names":[{"former":"k1"}]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"a long key", "POST", tokenOf[ScopeAdmin], `{"as":"same","names":[{"key":"` + strings.Repeat("k", 129) + `"}]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"too many", "POST", tokenOf[ScopeAdmin], many, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"a name for a key", "POST", tokenOf[ScopeAdmin], `{"as":"same","names":[{"account":"jdoe"}]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeNames{err: tc.err}
			e := newEnv(t, nil)
			if !tc.none {
				e.s.o.Names = f
			}
			w := e.do(tc.method, "/v1/held-names", tc.token, tc.body)
			if w.Code != tc.want {
				t.Fatalf("%d %s, want %d", w.Code, w.Body, tc.want)
			}
			if tc.code != "" {
				if got := decode[map[string]string](t, w)["code"]; got != tc.code {
					t.Errorf("code %q, want %q", got, tc.code)
				}
			}
			if got := strings.Join(f.calls, "|"); got != tc.call {
				t.Errorf("the core was asked %q, want %q", got, tc.call)
			}
			switch {
			case tc.want != http.StatusOK:
			case tc.method == "GET":
				if l := decode[[]HeldName](t, w); len(l) != 1 || l[0].Former[0].Reason != "left" {
					t.Errorf("the list: %+v", l)
				}
			default:
				if d := decode[NamesDecided](t, w); len(d.Decided) != 1 || d.Decided[0].Account != "jdoe" || len(d.Links) != 1 {
					t.Errorf("the decision: %+v", d)
				}
			}
		})
	}
}

// TestHeldNames_IPCDecisionNamesCLI: a decision over the IPC socket is made by
// aldapctl.
func TestHeldNames_IPCDecisionNamesCLI(t *testing.T) {
	t.Parallel()
	f := &fakeNames{}
	e := newEnv(t, nil)
	e.s.o.Names = f
	w := httptest.NewRecorder()
	e.ipc.ServeHTTP(w, request("POST", "/v1/held-names", "", `{"as":"other","names":[{"key":"k2"}]}`))
	if w.Code != http.StatusOK || len(f.calls) != 1 || f.calls[0] != "other [{k2 }] ipc cli" {
		t.Fatalf("%d %s, calls %q", w.Code, w.Body, f.calls)
	}
}
