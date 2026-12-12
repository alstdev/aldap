package admin

import (
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestStage25f_LinkButton_PanelRole: the card of an account with a role in
// the panel offers an operator no password link and says who creates it;
// an administrator with the role admin gets the form (SPEC §18.5,
// scenario 153). An account without a role keeps the form for operators.
func TestStage25f_LinkButton_PanelRole(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		role, panelRole string
		form            bool
	}{
		{core.RoleOperator, core.RoleViewer, false},
		{core.RoleOperator, core.RoleAdmin, false},
		{core.RoleOperator, "", true},
		{core.RoleAdmin, core.RoleOperator, true},
	} {
		for _, lang := range []string{"en", "uk"} {
			e := actionEnv(t, tc.role)
			e.lang = langHeader[lang]
			c := e.core.cards[dnKoval]
			c.PanelRole = tc.panelRole
			e.core.cards[dnKoval] = c
			body := e.get(cardHref(dnKoval)).body
			if got := strings.Contains(body, `action="/users/link"`); got != tc.form {
				t.Errorf("%s, %s viewing an account with role %q: form %v, want %v", lang, tc.role, tc.panelRole, got, tc.form)
			}
			if got := strings.Contains(body, e.text("user.link.admin_only")); got == tc.form {
				t.Errorf("%s, %s viewing an account with role %q: note %v", lang, tc.role, tc.panelRole, got)
			}
		}
	}
}
