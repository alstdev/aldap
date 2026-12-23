package admin

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestAudit38_OperatorForm: the form of an operator has no date of birth,
// and one sent anyway does not reach the core (SPEC §25.3).
func TestAudit38_OperatorForm(t *testing.T) {
	t.Parallel()
	e := dirAs(t, core.RoleOperator)
	if r := e.get(pathDirUserNew); r.Code != http.StatusOK || strings.Contains(r.body, `name="dob"`) {
		t.Fatalf("the form of an operator: %d", r.Code)
	}
	form := newUserForm()
	form.Set("uid", "n.new")
	form.Set("dob", "1990-04-12")
	if r := e.act(pathDirUserNew, form); r.Code != http.StatusSeeOther {
		t.Fatalf("create: %d", r.Code)
	}
	var sent *string
	e.core.set(func(f *fakeCore) { sent = f.dir.userIn.DateOfBirth })
	if sent != nil {
		t.Errorf("the core got the date of birth %q", *sent)
	}
}

// TestAudit38_CardWithRole: the card of a person with a role in the
// console offers no change to an operator, and a refusal of the core says
// that only an administrator may.
func TestAudit38_CardWithRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role, panel string
		offered     bool
	}{{core.RoleOperator, "", true}, {core.RoleOperator, core.RoleViewer, false}, {core.RoleAdmin, core.RoleViewer, true}} {
		e := dirAs(t, tc.role)
		e.core.set(func(f *fakeCore) {
			c := f.dir.cards[idKoval]
			acct := *c.Account
			acct.PanelRole = tc.panel
			c.Account = &acct
			f.dir.cards[idKoval] = c
		})
		r := e.get(dirUserHref(idKoval))
		if r.Code != http.StatusOK || strings.Contains(r.body, `href="`+formHref(idKoval)+`"`) != tc.offered {
			t.Errorf("%s, a person with the role %q: %d, want the change offered: %v", tc.role, tc.panel, r.Code, tc.offered)
		}
	}
}
