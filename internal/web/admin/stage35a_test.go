package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestStage35a_LockScope: the list of locks and the card say where a
// lock of an account applies, and the card has one button per account
// (SPEC §38.3).
func TestStage35a_LockScope(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.signIn()
	locks := []core.Lock{
		{Target: core.TargetAccount, Key: "o.koval", Until: day(12, 10, 10, 46), Failures: 3, Source: "auto", Profile: "chat", Scope: core.ScopeApp},
		{Target: core.TargetAccount, Key: "o.koval", Until: day(12, 10, 10, 50), Failures: 10, Source: "auto", Scope: core.ScopeAll},
		{Target: core.TargetAccount, Key: "o.koval", Until: day(12, 10, 11, 5), Failures: 4, Source: "auto", Scope: core.ScopeDirectory},
	}
	e.core.set(func(f *fakeCore) {
		f.locks = locks
		card := f.cards[dnKoval]
		card.Locks = locks
		f.cards[dnKoval] = card
	})
	r := e.get(pathLocks)
	for _, want := range []string{
		`<td>3 failed sign-ins</td><td class="mono">chat</td>`,
		`<td>10 failed sign-ins</td><td>All applications</td>`,
		`<td>4 failed sign-ins</td><td>Applications that check the directory password</td>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %s", want)
		}
	}

	r = e.get(cardHref(dnKoval))
	for _, want := range []string{
		`<span class="small">In the application chat</span>`,
		`<span class="small">All applications</span>`,
		`<span class="small">Applications that check the directory password</span>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the card lacks %s", want)
		}
	}
	// One button per lock and one for all of them (SPEC §38.3).
	for _, want := range []string{
		`<input type="hidden" name="scope" value="app">
<input type="hidden" name="profile" value="chat">
<button class="btn-plain btn-small" type="submit" aria-label="Remove the lock: In the application chat">Remove this lock</button>`,
		`<input type="hidden" name="scope" value="all">
<button class="btn-plain btn-small" type="submit" aria-label="Remove the lock: All applications">Remove this lock</button>`,
		`<input type="hidden" name="scope" value="directory">
<button class="btn-plain btn-small" type="submit" aria-label="Remove the lock: Applications that check the directory password">Remove this lock</button>`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the card lacks %s", want)
		}
	}
	if n := strings.Count(r.body, `>Remove all locks</button>`); n != 1 {
		t.Errorf("the card has %d buttons that remove every lock, want 1", n)
	}
	if n := strings.Count(r.body, `<input type="hidden" name="key" value="o.koval">`); n != 4 {
		t.Errorf("the card has %d forms that remove locks, want 4", n)
	}
}

// TestStage35b_UnlockForm: a form names every lock or one lock of a
// scope; any other scope is refused before the core. Not parallel: each
// case builds its own environment (memory, CLAUDE.md «Lessons»).
func TestStage35b_UnlockForm(t *testing.T) {
	for _, tc := range []struct {
		name        string
		scope, prof string
		wantCode    int
	}{
		{"app without its name", core.ScopeApp, "", http.StatusBadRequest},
		{"all with a name", core.ScopeAll, "chat", http.StatusBadRequest},
		{"unknown", "everywhere", "", http.StatusBadRequest},
		{"name without a scope", "", "chat", http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			r := e.act(pathUnlock, url.Values{"target": {core.TargetAccount}, "key": {"o.koval"}, "scope": {tc.scope}, "profile": {tc.prof}})
			if r.Code != tc.wantCode {
				t.Errorf("%d, want %d", r.Code, tc.wantCode)
			}
			if e.core.called("unlock account o.koval") != 0 {
				t.Error("the core was asked")
			}
		})
	}
}
