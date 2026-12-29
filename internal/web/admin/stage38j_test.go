package admin

import (
	"net/http"
	"regexp"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// reVariable is a variable part of an address.
var reVariable = regexp.MustCompile(`\{[^}]*\}`)

// TestHidden_CoreRefuses is TESTING 647: an address of the console that
// answers like an unknown one without a session does so for a session nobody
// confirmed too, also while the core is not there.
func TestHidden_CoreRefuses(t *testing.T) {
	t.Parallel()
	refusals := []error{core.ErrSession, core.ErrUnavailable, core.ErrBusy, core.ErrStoreLocked}
	seen := 0
	for _, pattern := range newEnv(t).h.Patterns() {
		method, path, _ := strings.Cut(pattern, " ")
		path = reVariable.ReplaceAllString(strings.TrimSuffix(path, "{$}"), "x")
		if method != http.MethodGet || strings.HasPrefix(path, "/assets/") {
			continue
		}
		seen++
		if newEnv(t).get(path).Code != http.StatusNotFound {
			continue
		}
		t.Logf("%s hides itself", path)
		for _, refusal := range refusals {
			e := newEnv(t)
			e.signIn()
			e.core.failWith("session", refusal)
			if r := e.get(path); r.Code != http.StatusNotFound {
				t.Errorf("%s: %v: %d, without a session 404", path, refusal, r.Code)
			}
		}
	}
	if seen < 40 {
		t.Fatalf("only %d addresses", seen)
	}
}
