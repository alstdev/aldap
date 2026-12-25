package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
)

// TestStage38d_SessionRequestAfterTheEnd: approve checks once more the role
// admin and the answer of the browser for a request for the permission too,
// under the lock that gives it (SPEC §33.4).
func TestStage38d_SessionRequestAfterTheEnd(t *testing.T) {
	for _, name := range []string{"role", "proof"} {
		t.Run(name, func(t *testing.T) {
			e, _, ls := permitEnv(t, 1)
			e.lazyBrowser = true
			code := e.askCode(ls[0])
			if name == "role" {
				e.dir.mu.Lock()
				e.dir.byName("admin0").role = config.RoleViewer
				e.dir.mu.Unlock()
			} else {
				e.clk.add(e.web.Admin.SessionProof.D() + 2*time.Minute)
			}
			if got, err := e.s.ApproveRequest(context.Background(), code, 0, "ipc"); !errors.Is(err, api.ErrSessionEnded) {
				t.Errorf("approve: %q %v, want %v", got.State, err, api.ErrSessionEnded)
			}
			if r, err := e.s.ServerRequest(code); err != nil || r.State != api.RequestInvalid {
				t.Errorf("the request afterwards: %q %v", r.State, err)
			}
			for _, ev := range e.ev.all() {
				if ev.Event == events.ServerRequest && ev.Data["action"] == "approved" {
					t.Errorf("the event of an approval: %+v", ev)
				}
			}
		})
	}
}

// lookupDir counts the names typed at the sign-in that were looked up.
type lookupDir struct {
	*fakeDir
	lookups atomic.Int64
}

func (d *lookupDir) AdminName(name string) (string, string) {
	d.lookups.Add(1)
	return d.fakeDir.AdminName(name)
}

// TestStage38d_LockedAddressBeforeTheName: the console asks for the lock of
// an address before it looks the typed name up, so a locked address learns
// nothing about the names and does not reach the directory.
func TestStage38d_LockedAddressBeforeTheName(t *testing.T) {
	d := &lookupDir{fakeDir: newFakeDir()}
	e := newEnv(t, withLimits(1000, 2), func(_ *config.Web, _ *config.Ratelimit, o *Options) {
		o.Directory = d
		o.Sleep = func(context.Context, time.Duration) {}
	})
	for _, name := range []string{"nobody-1", "nobody-2"} {
		if r := e.dirLogin(name, "Wrong-Password-1", "000000"); r.status != http.StatusUnauthorized {
			t.Fatalf("sign-in of %s: %d %s", name, r.status, r.body)
		}
	}
	if d.lookups.Load() == 0 {
		t.Fatal("no name was looked up before the lock: the test sees nothing")
	}
	d.lookups.Store(0)
	if r := e.dirLogin("nobody-3", "Wrong-Password-1", "000000"); r.status != http.StatusUnauthorized {
		t.Fatalf("sign-in from the locked address: %d %s", r.status, r.body)
	}
	if n := d.lookups.Load(); n != 0 {
		t.Errorf("%d names were looked up for a locked address", n)
	}
	if n := e.ev.count(events.WebLoginFail, ReasonBlocked); n != 1 {
		t.Errorf("%d events of a sign-in refused by the lock, want 1", n)
	}
}

// TestStage38d_ReasonClasses: the list of the reasons names every reason of
// a refused sign-in the schema of the events has, so a new one is not given
// to the roles below admin by accident nor hidden without a decision.
func TestStage38d_ReasonClasses(t *testing.T) {
	raw, err := os.ReadFile("../../docs/events.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	type props struct {
		Properties map[string]struct {
			Const string   `json:"const"`
			Enum  []string `json:"enum"`
		} `json:"properties"`
	}
	var schema struct {
		AllOf []struct {
			If   props `json:"if"`
			Then props `json:"then"`
		} `json:"allOf"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, rule := range schema.AllOf {
		kind := rule.If.Properties["event"].Const
		if kind != events.BindFail && kind != events.BindBlocked && kind != events.WebLoginFail {
			continue
		}
		for _, reason := range rule.Then.Properties["reason"].Enum {
			found[kind] = true
			if reasonClasses[reason] == reasonUnknown {
				t.Errorf("%s: the reason %q has no class", kind, reason)
			}
		}
	}
	if len(found) != 3 {
		t.Errorf("reasons of %d events were read, want 3", len(found))
	}
}
