package portal

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// TestAccount_Locks: the account screen says where sign-in is locked and
// until when, for each lock, and nothing about the attempts (SPEC §38.3).
func TestAccount_Locks(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := newEnv(t)
		e.lang = langHeader[lang]
		until := testNow.Add(20 * time.Minute)
		e.core.account.Locks = []core.PortalLock{
			{Scope: core.ScopeApp, Profile: "chat", Title: "Team <chat>", Until: until},
			{Scope: core.ScopeAll, Until: until.Add(time.Hour)},
			{Scope: core.ScopeDirectory, Until: until.Add(2 * time.Hour)},
		}
		e.signIn()
		r := e.get(pathHome)
		if r.Code != http.StatusOK {
			t.Fatalf("%s: status %d", lang, r.Code)
		}
		cat := e.h.Renderer().Bundle().Catalog(lang)
		for _, want := range []string{
			e.text("portal.account.lock.app", "name", "Team <chat>", "until", cat.DayTime(until, testNow)),
			e.text("portal.account.lock.all", "until", cat.DayTime(until.Add(time.Hour), testNow)),
			e.text("portal.account.lock.directory", "until", cat.DayTime(until.Add(2*time.Hour), testNow)),
			e.text("portal.account.lock.hint"),
		} {
			want = strings.NewReplacer("<", "&lt;", ">", "&gt;").Replace(want)
			if !strings.Contains(r.body, want) {
				t.Errorf("%s: the page lacks %q", lang, want)
			}
		}
	}

	// Without a lock the screen says nothing about locks.
	e := newEnv(t)
	e.signIn()
	r := e.get(pathHome)
	e.hasNot(r, "portal.account.lock.hint")
}
