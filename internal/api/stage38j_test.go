package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// lostToken are the ways a token loses what a call was let in with.
func lostToken(t *testing.T, name string, mod func(*config.API)) map[string]*AuthSettings {
	t.Helper()
	settings := func(refused bool, fn func(*config.API, int)) *AuthSettings {
		a := apiConfig()
		if mod != nil {
			mod(&a)
		}
		i := slices.IndexFunc(a.Tokens, func(x config.APIToken) bool { return x.Name == name })
		if i < 0 {
			t.Fatalf("no token %q", name)
		}
		closed := ""
		if refused {
			closed = fmt.Sprintf("api.token[%d]", i)
		}
		if fn != nil {
			fn(&a, i)
		}
		set, err := Prepare(a, secret.Default, func(path string) func() {
			if path == closed {
				return func() {}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	return map[string]*AuthSettings{
		"closed for its place": settings(true, nil),
		"taken out":            settings(false, func(a *config.API, i int) { a.Tokens = slices.Delete(a.Tokens, i, i+1) }),
		"another scope":        settings(false, func(a *config.API, i int) { a.Tokens[i].Scopes = []string{ScopeStatusRead} }),
		"another address":      settings(false, func(a *config.API, i int) { a.Tokens[i].AllowCIDRs = []string{"198.51.100.0/24"} }),
		"":                     settings(false, nil), // nothing is lost
	}
}

// TestApprovals_WaitAfterTheToken is TESTING.md 641: a call that waits for
// the requests ends at once when its token is closed or taken away, refused
// as a new call is, and never answers with the data of a person; a change of
// the settings that leaves the token does not end it.
func TestApprovals_WaitAfterTheToken(t *testing.T) {
	t.Parallel()
	for name, set := range lostToken(t, "messenger", withSystems) {
		t.Run("token "+name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, withSystems)
			f := &fakeApprovals{}
			e.s.o.Approvals = f
			h := e.s.Handler()
			w := httptest.NewRecorder()
			done := make(chan struct{})
			go func() {
				defer close(done)
				h.ServeHTTP(w, request("GET", "/v1/approvals?wait=30", tokSystem, ""))
			}()
			for deadline := time.Now().Add(10 * time.Second); e.s.streams.Load() == 0 && time.Now().Before(deadline); {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond) // it waits
			e.s.Apply(set)
			if name != "" {
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Error("the call still waits")
				}
			}
			f.set(ask())
			<-done
			if name == "" {
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), somePerson) {
					t.Errorf("a token that keeps everything: %d %s", w.Code, w.Body)
				}
				return
			}
			fresh := e.do("GET", "/v1/approvals", tokSystem, "")
			if w.Code != fresh.Code || w.Code/100 != 4 || w.Body.String() != fresh.Body.String() || w.Header().Get("ETag") != "" {
				t.Errorf("the waiting call: %d %s; a new one: %d %s", w.Code, w.Body, fresh.Code, fresh.Body)
			}
			if strings.Contains(w.Body.String(), somePerson) {
				t.Errorf("the data of a person: %s", w.Body)
			}
		})
	}
}

// TestApprovals_TokenLostInTheAnswer: the settings change while the list is
// made: the list of the old rights is not the answer.
func TestApprovals_TokenLostInTheAnswer(t *testing.T) {
	t.Parallel()
	sets := lostToken(t, "messenger", withSystems)
	synctest.Test(t, func(t *testing.T) {
		s := New(Options{Now: time.Now})
		defer s.cancel()
		a := apiConfig()
		withSystems(&a)
		if err := s.Configure(a, secret.Default); err != nil {
			t.Fatal(err)
		}
		f := &fakeApprovals{asks: []SystemApproval{ask()}}
		s.o.Approvals = &applying{fakeApprovals: f, apply: func() { s.Apply(sets["closed for its place"]) }}
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, request("GET", "/v1/approvals", tokSystem, ""))
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), somePerson) {
			t.Errorf("%d %s", w.Code, w.Body)
		}
	})
}

// applying puts other settings in force while the list is made.
type applying struct {
	*fakeApprovals
	apply func()
}

func (a *applying) SystemApprovals(system string) ([]SystemApproval, error) {
	if a.apply != nil {
		a.apply()
		a.apply = nil
	}
	return a.fakeApprovals.SystemApprovals(system)
}

// partVault gives its copy in two parts, the second one once it is told.
type partVault struct {
	*fakeVault
	started, more chan struct{}
	err           chan error
}

func (v *partVault) StoreBackup(_ context.Context, w io.Writer) error {
	if _, err := io.WriteString(w, strings.Repeat("a", 64<<10)); err != nil {
		return err
	}
	close(v.started)
	<-v.more
	_, err := io.WriteString(w, "second part")
	v.err <- err
	return err
}

// TestStoreBackup_TokenLost: a copy that is being read breaks off when its
// token is taken away; the client sees that it is not whole.
func TestStoreBackup_TokenLost(t *testing.T) {
	t.Parallel()
	for name, set := range lostToken(t, "t-"+ScopeAdmin, nil) {
		if name == "another address" {
			continue // the client of the test comes from its own address
		}
		t.Run("token "+name, func(t *testing.T) {
			t.Parallel()
			e, fv := newVaultEnv(t)
			v := &partVault{fakeVault: fv, started: make(chan struct{}), more: make(chan struct{}), err: make(chan error, 1)}
			e.s.o.Vault = v
			base := serveTCP(t, e)
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/v1/store/backup", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tokAdmin)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			<-v.started
			e.s.Apply(set)
			close(v.more)
			body, err := io.ReadAll(resp.Body)
			werr := <-v.err
			if name == "" {
				if err != nil || werr != nil || !strings.HasSuffix(string(body), "second part") {
					t.Errorf("a token that keeps everything: %v, %v, %d bytes", err, werr, len(body))
				}
				return
			}
			if err == nil || werr == nil || strings.Contains(string(body), "second part") {
				t.Errorf("read %d bytes, %v; written: %v", len(body), err, werr)
			}
		})
	}
}

// checkVault checks its logs until it is told.
type checkVault struct {
	*fakeVault
	started, more chan struct{}
}

func (v *checkVault) VerifyPrivacyLog(ctx context.Context) (LogCheck, error) {
	close(v.started)
	<-v.more
	return v.fakeVault.VerifyPrivacyLog(ctx)
}

// TestLogVerify_TokenLost: the check of the logs reads for minutes; its
// answer goes to a token that may still have it.
func TestLogVerify_TokenLost(t *testing.T) {
	t.Parallel()
	for name, set := range lostToken(t, "t-"+ScopeAdmin, nil) {
		t.Run("token "+name, func(t *testing.T) {
			t.Parallel()
			e, fv := newVaultEnv(t)
			v := &checkVault{fakeVault: fv, started: make(chan struct{}), more: make(chan struct{})}
			e.s.o.Logs = v
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { done <- e.do(http.MethodPost, "/v1/privacy/log/verify", tokAdmin, "") }()
			<-v.started
			e.s.Apply(set)
			close(v.more)
			if w := <-done; (w.Code == http.StatusOK) != (name == "") || strings.Contains(w.Body.String(), `"entries"`) != (name == "") {
				t.Errorf("%d %s", w.Code, w.Body)
			}
		})
	}
}

// resettable is a fakeDrafts whose reset closes a recipient.
type resettable struct{ fakeDrafts }

func (f *resettable) ResetConsoleValues(req ResetRequest, _ string) (ResetResult, error) {
	out := ResetResult{Keys: []string{"events.syslog.data_location"}, Confirm: "print",
		Closes: []ResetCloses{{Kind: "events", Name: "syslog", Problem: "no_place", Key: "events.syslog.data_location"}}}
	switch {
	case req.Check:
		return out, nil
	case req.Confirm != "print":
		return ResetResult{}, errors.Join(errors.New("reset"), &ResetConfirmError{Check: out})
	}
	return ResetResult{Keys: out.Keys}, nil
}

// TestConsoleReset_Confirm is TESTING.md 643 of the API: a reset that closes
// recipients of data answers 409 with their list until it is confirmed.
func TestConsoleReset_Confirm(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.s.o.Drafts = &resettable{}
	do := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		e.ipc.ServeHTTP(w, request(http.MethodPost, "/v1/console/values/reset", "", body))
		return w
	}
	const closes = `"closes":[{"kind":"events","name":"syslog","problem":"no_place","key":"events.syslog.data_location"}],"confirm":"print"`
	for body, want := range map[string]struct {
		status int
		has    string
	}{
		`{"all":true,"check":true}`:      {http.StatusOK, closes},
		`{"all":true}`:                   {http.StatusConflict, closes},
		`{"all":true,"confirm":"other"}`: {http.StatusConflict, `"code":"confirm"`},
		`{"all":true,"confirm":"print"}`: {http.StatusOK, `{"keys":["events.syslog.data_location"]}`},
	} {
		if w := do(body); w.Code != want.status || !strings.Contains(w.Body.String(), want.has) {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
}
