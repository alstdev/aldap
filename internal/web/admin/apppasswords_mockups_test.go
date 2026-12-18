package admin

import (
	"net/http"
	"testing"

	"aldap/internal/web/core"
	"aldap/internal/web/webtest"
)

// TestUserAppPasswords_MatchesMockup compares the card of a user with
// passwords of applications, as the role operator sees it with the
// revocation of one password confirmed open, with its mockup in both
// languages (SPEC §31.5). The rest of the card differs from the mockup as
// the card of TestUser_MatchesMockup does (userDiff). Like the other tests
// of the package that make an env per case, it is not parallel.
func TestUserAppPasswords_MatchesMockup(t *testing.T) {
	for _, lang := range []string{"en", "uk"} {
		t.Run(lang, func(t *testing.T) {
			e := actionEnv(t, core.RoleOperator)
			e.lang = langHeader[lang]
			withAppPasswords(e)
			r := e.get(revokeOpen("chat"))
			if r.Code != http.StatusOK {
				t.Fatalf("%s: %d", lang, r.Code)
			}
			name := lang + "/admin-user-app-passwords.html"
			webtest.CheckNoInline(t, name, r.body)
			d := userDiff[lang]
			sameText(t, name, pageText(r.body, false), mockupText(t, lang, "admin-user-app-passwords.html"), d.mockup, d.page)
		})
	}
}
