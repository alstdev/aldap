package webapi

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
)

// TestAudit38_ImportCheckSurvivesCookie: the check of an import is kept for the
// session, also after the console replaced its cookie.
func TestAudit38_ImportCheckSurvivesCookie(t *testing.T) {
	o := newOwnEnv(t)
	l := o.sessions[admin]
	c := decodeBody[ImportCheck](t, o.checkFile(admin, "format=ldif", o.importFile()))
	l = o.extend(l, testKey)
	if r := o.as(l, http.MethodGet, "dir/import/check/"+c.ID, nil); r.status != http.StatusOK {
		t.Errorf("the check after a new cookie: %d %s", r.status, r.body)
	}
}

// TestAudit38_ChangeAfterTheEnd: a request of the kind change of a session
// whose browser no longer proves its key, or whose account lost the role
// admin, is not applied.
func TestAudit38_ChangeAfterTheEnd(t *testing.T) {
	for _, name := range []string{"role", "proof"} {
		t.Run(name, func(t *testing.T) {
			d := &fakeDrafts{}
			e, _, ls := permitEnv(t, 1, withDrafts(d))
			e.lazyBrowser = true
			code := e.changeCode(ls[0], "d1")
			if name == "role" {
				e.dir.mu.Lock()
				e.dir.byName("admin0").role = config.RoleViewer
				e.dir.mu.Unlock()
			} else {
				e.clk.add(e.web.Admin.SessionProof.D() + 2*time.Minute)
			}
			got, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc")
			if !errors.Is(err, api.ErrSessionEnded) || len(got.Applied) != 0 {
				t.Errorf("approve: %v %v", got.Applied, err)
			}
			if r, err := e.s.ServerRequest(code); err != nil || r.State != api.RequestInvalid {
				t.Errorf("the request afterwards: %q %v", r.State, err)
			}
		})
	}
}
