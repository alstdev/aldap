package api

import (
	"net/http"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/ratelimit"
)

// TestLocks_DeleteScope: DELETE removes every lock of a key, or one lock
// named by scope (and profile for an application); a scope that names no
// lock is refused (SPEC §38.3).
func TestLocks_DeleteScope(t *testing.T) {
	e := newEnv(t, nil)
	cfg := config.Default().Ratelimit
	p, err := e.lim.Policy("chat", cfg)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < cfg.Account.MaxFailures; i++ {
		h := e.lim.HashPassword([]byte{byte(i)})
		if p.PreBind("192.0.2.30", "kate", h).Allowed {
			p.Record(ratelimit.Outcome{IP: "192.0.2.30", Account: "kate", PwHash: h, Reason: "invalid_password", Elapsed: time.Millisecond})
		}
	}
	e.lim.LockAccount("kate", e.clk.now().Add(time.Hour), ratelimit.SourceAPI)
	for _, path := range []string{"/v1/locks/account/kate?scope=app", "/v1/locks/account/kate?scope=all&profile=chat", "/v1/locks/account/kate?scope=sub", "/v1/locks/account/kate?profile=chat"} {
		if w := e.do("DELETE", path, tokLocksW, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := e.do("DELETE", "/v1/locks/account/kate?scope=app&profile=mail", tokLocksW, ""); w.Code != http.StatusNotFound {
		t.Errorf("a lock of another application: %d", w.Code)
	}
	if w := e.do("DELETE", "/v1/locks/account/kate?scope=app&profile=chat", tokLocksW, ""); w.Code != http.StatusNoContent {
		t.Fatalf("the lock of chat: %d %s", w.Code, w.Body.String())
	}
	ls := decode[[]lock](t, e.do("GET", "/v1/locks", tokLocksR, ""))
	if len(ls) != 1 || ls[0].Scope != ratelimit.ScopeAll {
		t.Fatalf("locks after removing the lock of chat = %+v", ls)
	}
	if w := e.do("DELETE", "/v1/locks/account/kate", tokLocksW, ""); w.Code != http.StatusNoContent {
		t.Errorf("every lock: %d", w.Code)
	}
}
