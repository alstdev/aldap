package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// fakeLost is the controller of the accounts that lost their role.
type fakeLost struct {
	err   error
	calls []string
}

func (f *fakeLost) Admins() ([]Admin, error)         { return nil, f.err }
func (f *fakeLost) LostAdmins() ([]LostAdmin, error) { return nil, f.err }

func (f *fakeLost) ConfirmLost(_ context.Context, keys []string, by string) ([]string, error) {
	f.calls = append(f.calls, fmt.Sprintf("%v %s", keys, by))
	return []string{"jdoe"}, f.err
}

// TestConfirmLost_Routes is TESTING 683: the loss of a role is confirmed with
// the scope admin alone, for the accounts named by their keys.
func TestConfirmLost_Routes(t *testing.T) {
	t.Parallel()
	const good = `{"keys":["k1","k2"]}`
	for _, tc := range []struct {
		name, token, body string
		err               error
		none              bool
		want              int
		code, call        string
	}{
		{"confirmed", tokenOf[ScopeAdmin], good, nil, false, http.StatusOK, "", "[k1 k2] t-admin"},
		{"no right", tokenOf[ScopeLocksWrite], good, nil, false, http.StatusForbidden, "", ""},
		{"no token", "", good, nil, false, http.StatusUnauthorized, "", ""},
		{"no store", tokenOf[ScopeAdmin], good, nil, true, http.StatusNotFound, "no_store", ""},
		{"nobody waits", tokenOf[ScopeAdmin], good, ErrLossKnown, false, http.StatusNotFound, "not_waiting", "[k1 k2] t-admin"},
		{"locked", tokenOf[ScopeAdmin], good, ErrStoreLocked, false, http.StatusServiceUnavailable, "store_locked", "[k1 k2] t-admin"},
		{"a broken store", tokenOf[ScopeAdmin], good, errors.New("page 7"), false, http.StatusInternalServerError, "internal", "[k1 k2] t-admin"},
		{"no keys", tokenOf[ScopeAdmin], `{"keys":[]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"an empty key", tokenOf[ScopeAdmin], `{"keys":["k1",""]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"a long key", tokenOf[ScopeAdmin], `{"keys":["` + strings.Repeat("k", 129) + `"]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"too many", tokenOf[ScopeAdmin], `{"keys":[` + strings.Repeat(`"k",`, maxNames) + `"k"]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
		{"names", tokenOf[ScopeAdmin], `{"accounts":["jdoe"]}`, nil, false, http.StatusBadRequest, "bad_request", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := &fakeLost{err: tc.err}
			e := newEnv(t, nil)
			e.s.o.Admins = f
			if tc.none {
				e.s.o.Admins = nil
			}
			w := e.do("POST", "/v1/admins/lost", tc.token, tc.body)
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
			if tc.want == http.StatusOK {
				if out := decode[LossConfirmed](t, w); len(out.Confirmed) != 1 || out.Confirmed[0] != "jdoe" {
					t.Errorf("the answer: %+v", out)
				}
			}
		})
	}
}
