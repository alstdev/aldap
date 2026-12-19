package api

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeAges answers /v1/passwords/expiry and remembers the last query.
type fakeAges struct {
	mu   sync.Mutex
	last ExpiryQuery
	err  error
}

func (f *fakeAges) PasswordExpiry(_ context.Context, q ExpiryQuery) (PasswordExpiryList, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = q
	date := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	return PasswordExpiryList{On: true, Expiring: 1, Passwords: []PasswordExpiry{{Account: "alice.adams", Kind: AgeKindMain, State: AgeDate, Date: &date}}}, f.err
}

// TestPasswordExpiry_Query (SPEC §31.9): the scope admin reads the list;
// the filter reaches the core as given; an invalid filter, another scope
// and a server.mode without own passwords are refused.
func TestPasswordExpiry_Query(t *testing.T) {
	e := newEnv(t, nil)
	if w := e.do("GET", "/v1/passwords/expiry", tokAdmin, ""); w.Code != http.StatusNotFound || !strings.Contains(w.Body.String(), "not_vault") {
		t.Fatalf("without own passwords: %d %s", w.Code, w.Body.String())
	}
	f := &fakeAges{}
	e.s.o.Ages = f
	month := 720 * time.Hour
	tests := []struct {
		query string
		code  int
		want  ExpiryQuery
	}{
		{"", http.StatusOK, ExpiryQuery{}},
		{"account=+alice.adams+&kind=main", http.StatusOK, ExpiryQuery{Account: "alice.adams", Kind: AgeKindMain}},
		{"within=720h&kind=app", http.StatusOK, ExpiryQuery{Kind: AgeKindApp, Within: &month}},
		{"within=0s&kind=console", http.StatusOK, ExpiryQuery{Kind: AgeKindConsole, Within: new(time.Duration)}},
		{"kind=other", http.StatusBadRequest, ExpiryQuery{}},
		{"within=-1h", http.StatusBadRequest, ExpiryQuery{}},
		{"within=87601h", http.StatusBadRequest, ExpiryQuery{}},
		{"within=soon", http.StatusBadRequest, ExpiryQuery{}},
		{"account=" + strings.Repeat("a", 257), http.StatusBadRequest, ExpiryQuery{}},
	}
	for _, tc := range tests {
		t.Run(tc.query, func(t *testing.T) {
			f.last = ExpiryQuery{Account: "-"}
			w := e.do("GET", "/v1/passwords/expiry?"+tc.query, tokAdmin, "")
			if w.Code != tc.code {
				t.Fatalf("%d %s", w.Code, w.Body.String())
			}
			if tc.code != http.StatusOK {
				if f.last.Account != "-" {
					t.Fatalf("a refused query reached the core: %+v", f.last)
				}
				return
			}
			got := decode[PasswordExpiryList](t, w)
			if !got.On || len(got.Passwords) != 1 || got.Passwords[0].Date == nil {
				t.Fatalf("answer: %s", w.Body.String())
			}
			if f.last.Account != tc.want.Account || f.last.Kind != tc.want.Kind || (f.last.Within == nil) != (tc.want.Within == nil) ||
				(f.last.Within != nil && *f.last.Within != *tc.want.Within) {
				t.Fatalf("query %+v, want %+v", f.last, tc.want)
			}
		})
	}
	for _, tok := range []string{tokLocksW, tokLocksR, tokStatus} {
		if w := e.do("GET", "/v1/passwords/expiry", tok, ""); w.Code != http.StatusForbidden {
			t.Errorf("with %s: %d", tok, w.Code)
		}
	}
	if w := e.do("GET", "/v1/passwords/expiry", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", w.Code)
	}
	f.err = ErrStoreLocked
	if w := e.do("GET", "/v1/passwords/expiry?"+url.Values{"kind": {"main"}}.Encode(), tokAdmin, ""); w.Code != http.StatusServiceUnavailable {
		t.Errorf("locked: %d %s", w.Code, w.Body.String())
	}
}
