package vdir

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/upstream"
)

// fakeCapture is the server an account was moved from: it accepts the
// password srcPW of an account and keeps it in the own passwords.
type fakeCapture struct {
	mu      sync.Mutex
	fl      *fakeLocal
	applies map[string]bool   // entryUUID → moved from the server
	srcPW   map[string]string // entryUUID → its password there
	err     error
	calls   int
	profile string
	// took is how long the server takes to check a password.
	took time.Duration
}

func (c *fakeCapture) Time() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.took
}

func (c *fakeCapture) Applies(a *dirstate.Account) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.applies[a.ID]
}

func (c *fakeCapture) Capture(ctx context.Context, a *dirstate.Account, password []byte, profile string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.calls++
	c.profile = profile
	if c.fl.clock != nil {
		c.fl.clock.sleep(ctx, c.took)
	}
	if c.err != nil {
		return c.err
	}
	if c.srcPW[a.ID] != string(password) {
		return &upstream.BindError{Reason: upstream.ReasonInvalidPassword, Err: errors.New("invalid credentials")}
	}
	c.fl.mu.Lock()
	c.fl.pw[a.Key()] = string(password)
	c.fl.mu.Unlock()
	return nil
}

func (c *fakeCapture) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

const (
	annID = "00000000-0000-4000-8000-000000000001"
	bobID = "00000000-0000-4000-8000-000000000002"
	cidID = "00000000-0000-4000-8000-000000000003"
)

// TestOwn_Capture covers TESTING 122 and 124 on the profile side: until
// the end of the capture period a moved account without an own password
// is checked on the server it came from, and a password it accepts is
// kept; the next bind is checked here only. A wrong password keeps
// nothing; an account with an own password, one that was not moved and
// one the access state refuses never reach the server.
func TestOwn_Capture(t *testing.T) {
	t.Parallel()
	f, fl := ownFixture(t, nil)
	c := &fakeCapture{fl: fl, applies: map[string]bool{annID: true, bobID: true, cidID: true},
		srcPW: map[string]string{annID: "ann-source-pass", bobID: "bob-source-pass", cidID: "cid-source-pass"}}
	f.d.o.Local.Capture = c

	if res, reason := f.ownBind(t, "ann", "ann-source-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("the password of the server: %v %q", res, reason)
	}
	if ev := f.ev.last(events.BindOK); ev.Data["via"] != "directory" {
		t.Errorf("bind_ok data = %v", ev.Data)
	}
	if c.count() != 1 || c.profile != "app" {
		t.Fatalf("capture calls = %d, profile %q", c.count(), c.profile)
	}
	if fl.pw[f.key(t, "ann")] != "ann-source-pass" {
		t.Fatal("the password is not kept")
	}
	if res, _ := f.ownBind(t, "ann@example.org", "ann-source-pass"); res.Code != ldap.LDAPResultSuccess || c.count() != 1 {
		t.Fatalf("the next bind: %v, capture calls %d (the server must not be asked again)", res, c.count())
	}
	if res, reason := f.ownBind(t, "ann", "another-password"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonInvalidPassword) || c.count() != 1 {
		t.Fatalf("a wrong password after the capture: %v %q, capture calls %d", res, reason, c.count())
	}

	// A wrong password keeps nothing.
	if res, reason := f.ownBind(t, "bob", "not-the-password"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonInvalidPassword) {
		t.Fatalf("a wrong password: %v %q", res, reason)
	}
	if _, ok := fl.pw[f.key(t, "bob")]; ok || c.count() != 2 {
		t.Fatalf("a wrong password is kept, or the server was not asked (%d)", c.count())
	}
	// The access state applies before the server is asked.
	if _, reason := f.ownBind(t, "cid", "cid-source-pass"); reason != dirstate.ReasonDisabled || c.count() != 2 {
		t.Fatalf("a disabled account: %q, capture calls %d", reason, c.count())
	}
	// The server lost the entry, or the account got a password meanwhile.
	c.err = ErrNotCaptured
	if res, reason := f.ownBind(t, "bob", "bob-source-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonNoLocalPassword) {
		t.Fatalf("not captured: %v %q", res, reason)
	}
	// The server does not answer.
	c.err = upstream.ErrUnavailable
	if res, _ := f.ownBind(t, "bob", "bob-source-pass"); res.Code != ldap.LDAPResultUnavailable {
		t.Fatalf("server down: %v", res)
	}
	// After the period, or for an account not moved: no server.
	c.mu.Lock()
	c.err, c.applies[bobID] = nil, false
	c.mu.Unlock()
	n := c.count()
	if res, reason := f.ownBind(t, "bob", "bob-source-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonNoLocalPassword) || c.count() != n {
		t.Fatalf("not moved or after the date: %v %q, capture calls %d", res, reason, c.count()-n)
	}
}

// TestOwn_CaptureNoTOTP: a profile with 2FA never checks a password on
// the server: a bind there needs an own password and a code.
func TestOwn_CaptureNoTOTP(t *testing.T) {
	t.Parallel()
	f, fl := ownFixture(t, func(p *config.Profile) { p.SecondFactor = "totp" })
	c := &fakeCapture{fl: fl, applies: map[string]bool{annID: true}, srcPW: map[string]string{annID: "ann-source-pass"}}
	f.d.o.Local.Capture = c
	fl.code[f.key(t, "ann")] = "123456"
	if res, reason := f.ownBind(t, "ann", "ann-source-pass123456"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonNoLocalPassword) || c.count() != 0 {
		t.Fatalf("2FA profile: %v %q, capture calls %d", res, reason, c.count())
	}
}
