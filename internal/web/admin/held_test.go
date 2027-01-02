package admin

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// sampleNames are accounts that wait for a decision: one because of an entry
// with everything kept, one because of two entries.
func sampleNames() []core.HeldName {
	since, until := day(12, 9, 10, 0), time.Date(2027, 1, 20, 12, 0, 0, 0, time.Local)
	return []core.HeldName{
		{Account: "o.koval", Key: "k-new", DN: dnKoval, Upstream: "corp", Since: since, Former: []core.FormerEntry{
			{Key: "k-old", Account: "olena.koval", Blocked: true, Reason: "Lost laptop", Until: &until, Inactive: true, Password: true, TOTP: true, Role: core.RoleOperator}}},
		{Account: "m.bondar", Key: "k-new2", DN: "CN=m.bondar,DC=example,DC=org", Upstream: "corp", Since: since, Former: []core.FormerEntry{
			{Key: "k-old2", Unasked: true, Erased: true}, {Key: "k-old3", Account: "m.bondar", TOTP: true}}},
	}
}

// TestHeldNames_Page is TESTING 680: the page tells who waits, who had the name
// and what is kept of each, without a key in sight.
func TestHeldNames_Page(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		r := e.get(pathHeld)
		e.has(r, "held.title", "held.none")
		if strings.Contains(r.body, `action="`+pathHeld+`"`) {
			t.Errorf("%s: a form without an account to decide about", lang)
		}
		e.core.set(func(f *fakeCore) { f.heldNames = sampleNames() })
		r = e.get(pathHeld)
		if r.Code != http.StatusOK {
			t.Fatal(r.Code)
		}
		e.has(r, "held.lead", "held.same", "held.same_text", "held.another", "held.another_text", "held.gone", "held.unasked", "held.nameless",
			"held.kept.inactive", "held.kept.both", "held.kept.erased", "held.kept.totp")
		if n := strings.Count(r.body, `name="names"`); n != 3 || strings.Contains(r.body, " checked") {
			t.Errorf("%s: %d rows to choose, chosen already: %v", lang, n, strings.Contains(r.body, " checked"))
		}
		want := []string{"olena.koval", "Lost laptop", `value="k-new:k-old"`, `value="k-new2:k-old3"`, `href="` + strings.ReplaceAll(cardHref(dnKoval), "+", "&#43;") + `"`}
		if lang == "en" {
			want = append(want, "Blocked here until 20 Jan 2027. Reason: Lost laptop", "Had a role in the admin panel: Operator", `aria-label="Choose o.koval, earlier account olena.koval"`)
		}
		for _, w := range want {
			if !strings.Contains(r.body, w) {
				t.Errorf("%s: the page lacks %s", lang, w)
			}
		}
		if text := strings.ReplaceAll(strings.ReplaceAll(r.body, `value="k-new`, ""), ":k-old", ""); strings.Contains(text, "k-old") || strings.Contains(text, "k-new") {
			t.Errorf("%s: the page shows a key", lang)
		}
		// One row is chosen already: there is nothing to choose from.
		e.core.set(func(f *fakeCore) { f.heldNames = sampleNames()[:1] })
		if r := e.get(pathHeld); strings.Count(r.body, " checked") != 1 {
			t.Errorf("%s: the only row is not chosen", lang)
		}
	}
}

// TestHeldNames_Decide: a decision is about exactly the rows that were chosen,
// and the page says what became of it.
func TestHeldNames_Decide(t *testing.T) {
	const first, second, third = "k-new:k-old", "k-new2:k-old2", "k-new2:k-old3"
	for _, tc := range []struct {
		name   string
		as     string
		names  []string
		links  bool
		call   string
		notice string
		left   int
	}{
		{"same", "same", []string{first}, false, "names same [{k-new k-old}]", "held-same", 1},
		{"same, with a link", "same", []string{first}, true, "names same [{k-new k-old}]", "held-links", 1},
		{"other", "other", []string{first}, true, "names other [{k-new k-old}]", "held-other", 1},
		{"all", "other", []string{first, second, third}, false, "names other [{k-new k-old} {k-new2 k-old2} {k-new2 k-old3}]", "held-other", 0},
		{"one of two entries", "same", []string{second}, false, "names same [{k-new2 k-old2}]", "held-waiting", 2},
		{"one is gone", "same", []string{first, "k-gone:k-old"}, false, "names same [{k-new k-old} {k-gone k-old}]", "held-partial", 1},
		{"decided by another", "same", []string{"k-gone:k-old"}, false, "names same [{k-gone k-old}]", "changed", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.core.set(func(f *fakeCore) { f.heldNames, f.heldLinks = sampleNames(), tc.links })
			r := e.act(pathHeld, url.Values{"as": {tc.as}, "names": tc.names})
			if want := pathHeld + "?notice=" + tc.notice; r.Code != http.StatusSeeOther || r.Header().Get("Location") != want {
				t.Fatalf("%d %q, want %q", r.Code, r.Header().Get("Location"), want)
			}
			if e.core.called(tc.call) != 1 {
				t.Errorf("the core was not asked %q; calls: %v", tc.call, e.core.calls)
			}
			e.has(e.get(pathHeld+"?notice="+tc.notice), doneKeys[tc.notice])
			if n := len(e.core.heldNames); n != tc.left {
				t.Errorf("%d accounts wait, want %d", n, tc.left)
			}
		})
	}
}

// TestHeldNames_Refused: a form that chooses nothing or that no page of the
// panel writes asks the core nothing.
func TestHeldNames_Refused(t *testing.T) {
	many := make([]string, maxHeldPicked+1)
	for i := range many {
		many[i] = "k" + strconv.Itoa(i) + ":k-old"
	}
	for _, tc := range []struct {
		name   string
		form   url.Values
		status int
	}{
		{"nobody chosen", url.Values{"as": {"same"}}, http.StatusUnprocessableEntity},
		{"no decision", url.Values{"names": {"k-new:k-old"}}, http.StatusBadRequest},
		{"another decision", url.Values{"as": {"both"}, "names": {"k-new:k-old"}}, http.StatusBadRequest},
		{"no former entry", url.Values{"as": {"same"}, "names": {"k-new"}}, http.StatusBadRequest},
		{"an empty former entry", url.Values{"as": {"same"}, "names": {"k-new:"}}, http.StatusBadRequest},
		{"no account", url.Values{"as": {"same"}, "names": {":k-old"}}, http.StatusBadRequest},
		{"a long key", url.Values{"as": {"same"}, "names": {strings.Repeat("k", 300) + ":k-old"}}, http.StatusBadRequest},
		{"too many", url.Values{"as": {"same"}, "names": many}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := actionEnv(t, core.RoleAdmin)
			e.core.set(func(f *fakeCore) { f.heldNames = sampleNames() })
			r := e.act(pathHeld, tc.form)
			if r.Code != tc.status || e.core.called("names ") != 0 {
				t.Errorf("%d, want %d; calls: %v", r.Code, tc.status, e.core.calls)
			}
			if tc.status == http.StatusUnprocessableEntity {
				e.has(r, "held.choose", "held.same")
			}
		})
	}
}

// TestHeldNames_StepUp: after a while the decision asks for a fresh 2FA code,
// and the rows that were chosen are not lost on the way.
func TestHeldNames_StepUp(t *testing.T) {
	e := actionEnv(t, core.RoleAdmin)
	e.core.set(func(f *fakeCore) { f.heldNames, f.stale = sampleNames(), true })
	r := e.act(pathHeld, url.Values{"as": {"same"}, "names": {"k-new:k-old", "k-new2:k-old3"}})
	e.has(r, "stepup.title")
	for _, want := range []string{`name="names" value="k-new:k-old"`, `name="names" value="k-new2:k-old3"`, `name="as" value="same"`, `href="` + pathHeld + `"`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page of the code lacks %s", want)
		}
	}
	if len(e.core.heldNames) != 2 {
		t.Error("the decision was made without a code")
	}
}

// TestHeldNames_Roles: only the role admin sees the page; everybody sees on the
// list and on the card that the account waits.
func TestHeldNames_Roles(t *testing.T) {
	for _, role := range []string{core.RoleViewer, core.RoleOperator, core.RoleAdmin} {
		e := actionEnv(t, role)
		e.core.set(func(f *fakeCore) {
			f.heldNames = sampleNames()
			for dn, c := range f.cards {
				c.Held = true
				f.cards[dn] = c
			}
			for i := range f.users.Users {
				f.users.Users[i].Held, f.users.Users[i].Blocked = true, false
			}
		})
		r := e.get(pathHeld)
		if want := map[bool]int{true: http.StatusOK, false: http.StatusForbidden}[role == core.RoleAdmin]; r.Code != want {
			t.Errorf("%s: the page answers %d, want %d", role, r.Code, want)
		}
		if role != core.RoleAdmin && strings.Contains(r.body, "olena.koval") {
			t.Errorf("%s: the page shows who waits", role)
		}
		e.has(e.get(pathUsers), "users.access.held")
		card := e.get(cardHref(dnKoval))
		e.has(card, "user.held")
		if got := strings.Contains(card.body, `href="`+pathHeld+`"`); got != (role == core.RoleAdmin) {
			t.Errorf("%s: the card leads to the decision: %v", role, got)
		}
	}
}
