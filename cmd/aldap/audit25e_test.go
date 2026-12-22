package main

// Stage 25e audit: regression tests of the findings over a running daemon
// in vault mode (docs/AUDIT.md, «Stage 25e»).

import (
	"context"
	"net/http"
	"os"
	"sync"
	"testing"
	"time"

	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// TestAudit25e_TransitionBurst_KeepsAccountLimit: in the transition
// period a burst of sign-ins of an account without an own password, all
// with a wrong password, sends at most ratelimit.account.max_failures
// binds to the directory (finding E-4). The configuration keeps that limit
// below the lockout threshold of the directory, so the page cannot be
// used to lock an account there.
func TestAudit25e_TransitionBurst_KeepsAccountLimit(t *testing.T) {
	until := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	p := startPage(t, "transition_until = \""+until+"\"\n")
	const n, limit = 16, 3
	binds := p.r.dc.Calls().UserBinds()
	var wg sync.WaitGroup
	statuses := make([]int, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			statuses[i], _ = p.page(t, http.MethodPost, "login", webapi.PortalLogin{}, webapi.PortalLoginRequest{Username: "bob.brown", Password: "Wrong-Directory-Password-1"}, nil)
		}()
	}
	wg.Wait()
	for i, s := range statuses {
		if s != http.StatusUnauthorized {
			t.Fatalf("request %d: status %d, want 401", i, s)
		}
	}
	if got := p.r.dc.Calls().UserBinds() - binds; got > limit {
		t.Fatalf("%d binds with a wrong password reached the directory for one account in one burst; ratelimit.account.max_failures is %d", got, limit)
	}
}

// TestAudit25e_TransitionBind_CountedWhenHashBusy: a bind of the
// transition period that the directory refused counts as a failed
// sign-in even when the hash computed beside it did not run (finding
// E-6). Before the fix a busy queue or a browser that went away made the
// sign-in answer an error, and the web API counts no error: a client that
// kept the queue busy tried passwords on the directory uncounted.
func TestAudit25e_TransitionBind_CountedWhenHashBusy(t *testing.T) {
	until := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	p := startPage(t, "transition_until = \""+until+"\"\n")
	pw := p.r.d.state.vault.pw
	// Sign-ins of other names keep every hash slot busy.
	stop := make(chan struct{})
	var hogs sync.WaitGroup
	for range 8 {
		hogs.Add(1)
		go func() {
			defer hogs.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				_ = pw.Dummy(context.Background(), []byte("placeholder"))
			}
		}()
	}
	defer func() { close(stop); hogs.Wait() }()
	time.Sleep(50 * time.Millisecond)

	binds := p.r.dc.Calls().UserBinds()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type outcome struct {
		res webapi.UserSignIn
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := p.ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: "Wrong-Directory-Password-1"})
		done <- outcome{res, err}
	}()
	// The browser goes away once the bind reached the directory.
	deadline := time.Now().Add(10 * time.Second)
	for p.r.dc.Calls().UserBinds() == binds && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	cancel()
	got := <-done
	sent := p.r.dc.Calls().UserBinds() - binds
	if sent > 0 && (got.err != nil || got.res.Reason != webapi.ReasonInvalid) {
		t.Fatalf("%d bind with a wrong password reached the directory, yet the sign-in answered err=%v reason=%q: the web API counts no error against the account", sent, got.err, got.res.Reason)
	}
}

// TestAudit25e_Panel2FAReconnect_EndsSessions: an administrator whose
// authenticator was lost or stolen gets a new link for the 2FA of the
// panel and connects a new authenticator; a session opened with the
// replaced 2FA ends, as after a new password (finding E-32).
func TestAudit25e_Panel2FAReconnect_EndsSessions(t *testing.T) {
	p := startPanel(t, "proxy", "")
	p.connect2FA(t, "alice.adams")
	status, stolen := p.signIn(t, "alice.adams", "alice.adams-pass")
	if status != http.StatusOK {
		t.Fatalf("sign-in of alice.adams: %d", status)
	}
	// The 2FA of the panel is connected again through a new link: the old
	// secret no longer opens anything.
	p.connect2FA(t, "alice.adams")
	status, body := p.do(t, http.MethodGet, "session", stolen, nil, nil)
	if status != http.StatusUnauthorized {
		t.Fatalf("a session opened with the replaced 2FA still works after the 2FA was connected again: %d %s", status, body)
	}
}

// TestAudit25e_Reload_KeepsStoredPolicyValid: the policy values kept in
// the store override the configuration value by value (SPEC §18.4). A
// reload whose [vault.policy] is valid on its own but invalid together
// with them (min_length above a stored max_length) is refused, and the
// policy in force stays; otherwise no password could be set until an
// administrator found the conflict (finding E-24).
func TestAudit25e_Reload_KeepsStoredPolicyValid(t *testing.T) {
	r, _ := startLocal(t, "[web.admin]\nconsole_edit = [\"policy\"]\n", "")
	pw := r.d.state.vault.pw
	maxLen := 20
	if err := pw.SetPolicyOverride(vault.PolicyOverride{MaxLength: &maxLen}); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.path, append(b, "\n[vault.policy]\nmin_length = 30\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	o := r.d.opts
	o.State = r.d.state
	next, err := reload(context.Background(), r.d, r.path, true, o, nil)
	if err == nil {
		t.Cleanup(next.stop)
	}
	pol, perr := pw.Policy()
	if err == nil || perr != nil || pol.Validate() != nil {
		t.Fatalf("reload: %v; policy in force: min_length %d, max_length %d, %v", err, pol.MinLength, pol.MaxLength, pol.Validate())
	}
}
