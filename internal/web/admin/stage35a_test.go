package admin

import (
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
	if n := strings.Count(r.body, `<input type="hidden" name="key" value="o.koval">`); n != 1 {
		t.Errorf("the card has %d buttons that remove the locks of one account, want 1", n)
	}
}
