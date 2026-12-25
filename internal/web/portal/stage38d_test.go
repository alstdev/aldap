package portal

import (
	"net/http"
	"testing"

	"aldap/internal/web/core"
)

// TestStage38d_ConnectAppElsewhere: a step of connecting 2FA that the core
// refuses because of the address ends the session and leads to the sign-in
// (SPEC §36.6).
func TestStage38d_ConnectAppElsewhere(t *testing.T) {
	t.Parallel()
	for call, target := range map[string]string{"first-start": pathApp, "first-confirm": pathAppConfirm} {
		e := newEnv(t)
		e.core.set(func(f *fakeCore) { f.account.DirectoryPassword, f.account.TOTP = true, false })
		e.signIn()
		e.core.failWith(call, core.ErrAddress)
		r := e.act(target, confirmForm("", testCode))
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != pathSignIn+"?notice=ended" || e.cookies[cookieSession] != "" {
			t.Errorf("%s: %d %q", call, r.Code, r.Header().Get("Location"))
		}
	}
}
