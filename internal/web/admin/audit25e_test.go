package admin

// Stage 25e audit: regression tests of the findings in the pages of the
// panel (docs/AUDIT.md, «Stage 25e»).

import (
	"net/http"
	"testing"

	"aldap/internal/web/core"
)

// TestAudit25e_SyncPage_RefusedChanges: the page of a held update says
// what happens to an account the update expires or locks out in the
// directory (finding E-18: the guard counts them like disabled accounts),
// instead of reading as an account that leaves the copy.
func TestAudit25e_SyncPage_RefusedChanges(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{"en", "uk"} {
		e := actionEnv(t, core.RoleAdmin)
		e.lang = langHeader[lang]
		e.core.set(func(f *fakeCore) {
			h := f.held["chat"]
			h.Changes = []core.HeldChange{{Account: "o.koval", DN: dnKoval, Change: "expired"},
				{Account: "s.lee", DN: "CN=s.lee,OU=Office,DC=example,DC=org", Change: "locked_in_ad"}}
			f.held["chat"] = h
		})
		r := e.get(pathSync + "?app=chat")
		if r.Code != http.StatusOK {
			t.Fatalf("%s: %d", lang, r.Code)
		}
		e.has(r, "sync.change.expired", "sync.change.locked_ad")
		e.hasNot(r, "sync.change.removed", "sync.change.disabled")
	}
}
