//go:build integration

package main

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
	"aldap/internal/webapi"
)

const (
	aliceMoved   = "CN=Alice Adams,OU=Branch,DC=test,DC=aldap"
	newcomerPass = "password-of-the-newcomer"
)

// move gives an entry of the directory another DN, or deletes it when to is
// "". With newcomer its former DN goes to somebody else, who has a password
// of their own.
func (r *running) move(t *testing.T, from, to string, newcomer bool) {
	t.Helper()
	attrs := r.dc.Dir.Lookup(from).Clone().Attrs
	r.remove(t, from)
	if to != "" {
		e := &testdir.Entry{DN: to, Attrs: attrs}
		e.Set("distinguishedName", to)
		r.upsert(t, e)
	}
	if !newcomer {
		return
	}
	e := (&testdir.Entry{DN: from, Attrs: attrs}).Clone()
	e.Set("distinguishedName", from)
	e.Set("objectGUID", "the-newcomer-016")
	e.Set("entryUUID", testdir.UUID("the newcomer"))
	for _, a := range []string{"sAMAccountName", "uid"} {
		if e.Has(a) {
			e.Set(a, "newcomer")
		}
	}
	e.Set("userPrincipalName", "newcomer@test.aldap")
	e.Set("mail", "newcomer@test.aldap")
	e.Set("userPassword", newcomerPass)
	r.upsert(t, e)
}

// changes of the entry of a person after the copy was made, with the password
// that is typed for the person and what comes of it.
var entryChanges = []struct {
	name     string
	moved    bool
	newcomer bool
	own      bool // the password of the person, else that of the newcomer
	reason   string
}{
	{"moved", true, false, true, ""},
	{"moved, the DN is given again", true, true, true, ""},
	{"moved, the password of the newcomer", true, true, false, webapi.ReasonInvalid},
	{"deleted", false, false, true, webapi.ReasonEntryGone},
	{"deleted, the DN is given again", false, true, false, webapi.ReasonEntryGone},
}

// wentTo fails unless the passwords went to one entry, or to none.
func (r *running) wentTo(t *testing.T, moved bool, dn string) {
	t.Helper()
	want := []string(nil)
	if moved {
		want = []string{dn}
	}
	if tried := r.dc.Tried(); !slices.Equal(tried, want) {
		t.Errorf("the password went to %q, want %q", tried, want)
	}
}

// TestStage38o_PageOfTheEntry is TESTING.md 676: the user page and an
// application of the transition period check the password of the directory
// with the entry of the person, wherever it lies since the copy was made. The
// entry that has the former DN opens neither.
func TestStage38o_PageOfTheEntry(t *testing.T) {
	for _, kind := range bothKinds {
		for _, tt := range entryChanges {
			t.Run(kind+"/"+tt.name, func(t *testing.T) {
				if kind == "generic" {
					genericEnv(t)
				}
				t.Setenv("ALDAP_RATELIMIT_NEGATIVE_CACHE_TTL", "1ms")
				p := startPage(t, stage35aTransition())
				if kind == "generic" {
					p.r.genericUsers(t)
					p.r.syncCopy(t)
				}
				pw := map[bool]string{true: "bob.brown-pass", false: newcomerPass}[tt.own]
				to := map[bool]string{true: bobMoved}[tt.moved]
				p.r.move(t, bobDN, to, tt.newcomer)

				p.r.dc.ResetCalls()
				status, body, _ := p.pageLogin(t, "bob.brown", pw)
				if tt.reason == "" {
					want(t, "the page", status, body, http.StatusOK, "")
				} else {
					p.pageRefused(t, "the page", "bob.brown", status, body, tt.reason)
				}
				p.r.wentTo(t, tt.moved, to)

				p.r.dc.ResetCalls()
				err := p.r.userBind(t, "bob.brown", pw)
				if (err == nil) != (tt.reason == "") {
					t.Errorf("the application: %v", err)
				}
				p.r.wentTo(t, tt.moved, to)
				if tt.reason == webapi.ReasonEntryGone {
					waitEvents(t, p.r, "refused bind", events.BindFail, func(e events.Record) bool { return e.Reason == string(upstream.ReasonEntryGone) })
				}
			})
		}
	}
}

// TestStage38o_LinkOfTheEntry is TESTING.md 676: a link for 2FA takes the
// password of the directory of the person alone. Whoever has the former DN
// connects no 2FA to the account.
func TestStage38o_LinkOfTheEntry(t *testing.T) {
	for _, tt := range entryChanges {
		t.Run(tt.name, func(t *testing.T) {
			p := startAppLinks(t, "vault")
			link := p.appLink(t, "bob.brown")
			to := map[bool]string{true: bobMoved}[tt.moved]
			p.r.move(t, bobDN, to, tt.newcomer)
			p.r.dc.ResetCalls()
			status, body, secret, _ := p.linkStart(t, "bob.brown", link, map[bool]string{true: bobPass, false: newcomerPass}[tt.own])
			if tt.reason == "" {
				want(t, "the link", status, body, http.StatusOK, "")
			} else if status != http.StatusForbidden || secret != nil {
				t.Errorf("the link: %d %s, a secret is given: %v", status, body, secret != nil)
			}
			p.r.wentTo(t, tt.moved, to)
		})
	}
}

// TestStage38o_AdminOfTheEntry is TESTING.md 676: in proxy mode the admin
// panel takes the password of the directory of the administrator alone,
// wherever the entry lies since the administrators were read.
func TestStage38o_AdminOfTheEntry(t *testing.T) {
	for _, tt := range entryChanges {
		t.Run(tt.name, func(t *testing.T) {
			p := startPanel(t, "proxy", "")
			p.connect2FA(t, "alice.adams")
			to := map[bool]string{true: aliceMoved}[tt.moved]
			p.r.move(t, aliceDN, to, tt.newcomer)
			p.r.dc.ResetCalls()
			status, l := p.signIn(t, "alice.adams", map[bool]string{true: "alice.adams-pass", false: newcomerPass}[tt.own])
			if tt.reason != "" {
				p.refused(t, "the admin panel", "alice.adams", status, tt.reason)
			} else if status != http.StatusOK || l.Role != config.RoleAdmin {
				t.Errorf("the admin panel: %d %+v", status, l.SessionInfo)
			}
			p.r.wentTo(t, tt.moved, to)
		})
	}
}

// TestStage38o_PageOutsideBaseDN: base_dn is narrower than what the
// application serves. A person whose entry went to a part of the directory
// outside base_dn signs in to both.
func TestStage38o_PageOutsideBaseDN(t *testing.T) {
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			if kind == "generic" {
				genericEnv(t)
			}
			t.Setenv("ALDAP_UPSTREAM_AD_BASE_DN", "OU=Office,DC=test,DC=aldap")
			p := startPage(t, stage35aTransition())
			if kind == "generic" {
				p.r.genericUsers(t)
				p.r.syncCopy(t)
			}
			p.r.move(t, bobDN, bobMoved, false)
			p.r.dc.ResetCalls()
			status, body, _ := p.pageLogin(t, "bob.brown", "bob.brown-pass")
			want(t, "the page", status, body, http.StatusOK, "")
			p.r.wentTo(t, true, bobMoved)
			got := p.ctl.daemon().entryBases("ad")
			slices.Sort(got)
			if !slices.Equal(got, []string{"ou=Branch,dc=test,dc=aldap", "ou=Office,dc=test,dc=aldap"}) {
				t.Errorf("the subtrees of a person: %q", got)
			}
			p.r.dc.ResetCalls()
			if err := p.r.userBind(t, "bob.brown", "bob.brown-pass"); err != nil {
				t.Errorf("the application: %v", err)
			}
			p.r.wentTo(t, true, bobMoved)
		})
	}
}

// TestStage38o_PageBlockOfTheEntry: the entry of a person lies now where a
// block of somebody who is gone says. The pages refuse it before the password
// is sent, like an application, until an administrator says whether it is the
// same person (rule 5: the name is checked with the entry that was read).
func TestStage38o_PageBlockOfTheEntry(t *testing.T) {
	p := startPage(t, stage35aTransition())
	if _, err := p.ctl.BlockSet(t.Context(), api.BlockRequest{Account: "carol.clark", Reason: "left"}, "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	p.r.remove(t, carolDN)
	p.r.move(t, bobDN, carolDN, false)
	p.r.dc.ResetCalls()
	status, body, _ := p.pageLogin(t, "bob.brown", "bob.brown-pass")
	p.pageRefused(t, "the page", "bob.brown", status, body, webapi.ReasonNameHeld)
	p.r.wentTo(t, false, "")
}

// reasons signs in and returns the reason of the refusal, each time it is
// called.
func (p *panelRun) reasons(t *testing.T, account string, signIn func()) func() string {
	t.Helper()
	n := 0
	return func() string {
		t.Helper()
		n++
		signIn()
		var evs []events.Record
		eventually(t, fmt.Sprintf("refused sign-in %d of %s", n, account), func() bool {
			evs = p.events(events.WebLoginFail, func(e events.Record) bool { return e.Account == account })
			return len(evs) == n
		})
		return evs[n-1].Reason
	}
}

// TestStage38o_GoneIsCounted: a password for a person the directory has no
// more counts against the account like one for a name nobody has, and not for
// the lock of the directory, which was not asked.
func TestStage38o_GoneIsCounted(t *testing.T) {
	for _, tt := range []struct {
		name string
		try  func(t *testing.T) func() string // the reason of one sign-in
		gone string
	}{
		{"user page", func(t *testing.T) func() string {
			t.Helper()
			p := startPage(t, stage35aTransition())
			p.r.remove(t, bobDN)
			return p.reasons(t, "bob.brown", func() { p.pageLogin(t, "bob.brown", "bob.brown-pass") })
		}, webapi.ReasonEntryGone},
		{"link", func(t *testing.T) func() string {
			t.Helper()
			p := startAppLinks(t, "vault")
			link := p.appLink(t, "bob.brown")
			p.r.remove(t, bobDN)
			return p.reasons(t, "bob.brown", func() { p.linkStart(t, "bob.brown", link, bobPass) })
		}, webapi.ReasonInvalid},
		{"admin panel", func(t *testing.T) func() string {
			t.Helper()
			p := startPanel(t, "proxy", "")
			p.connect2FA(t, "alice.adams")
			p.r.remove(t, aliceDN)
			return p.reasons(t, "alice.adams", func() { p.signIn(t, "alice.adams", "alice.adams-pass") })
		}, webapi.ReasonEntryGone},
	} {
		for _, scope := range []string{"ACCOUNT_DIRECTORY", "ACCOUNT_TOTAL"} {
			t.Run(tt.name+"/"+scope, func(t *testing.T) {
				t.Setenv("ALDAP_RATELIMIT_"+scope+"_MAX_FAILURES", "1")
				once := tt.try(t)
				first := once()
				if first != tt.gone {
					t.Fatalf("the first sign-in: %q, want %q", first, tt.gone)
				}
				if second := once(); (second == first) != (scope == "ACCOUNT_DIRECTORY") {
					t.Errorf("the first sign-in: %q, the second: %q", first, second)
				}
			})
		}
	}
}

// TestStage38o_BlockOfAName is TESTING.md 678: a block is lifted by its key or
// by the name its person has now. The name it shows may be somebody else's by
// then: alone it lifts nothing, and the answer names the keys to choose from
// (SPEC §50.2, rule 7).
func TestStage38o_BlockOfAName(t *testing.T) {
	for _, mode := range []string{"proxy", "vault"} {
		t.Run(mode, func(t *testing.T) {
			r, _ := namedStore(t, mode)
			ctl := r.controller()
			key := r.keyOf(t, "generic", bobDN)
			lift := func(name string) error {
				return ctl.BlockRemove(t.Context(), name, "admin", api.BlockSourceAPI, "admin")
			}
			block := func() {
				t.Helper()
				if b, err := ctl.BlockSet(t.Context(), api.BlockRequest{Account: "bob.brown", Reason: "left"}, "admin", api.BlockSourceAPI, "admin"); err != nil || b.Key != key {
					t.Fatalf("block: %+v %v", b, err)
				}
			}
			still := func(what string, err, want error) {
				t.Helper()
				if !errors.Is(err, want) {
					t.Errorf("%s: %v, want %v", what, err, want)
				}
				if list, err := ctl.Blocks(); err != nil || len(list) != 1 || list[0].Key != key {
					t.Errorf("%s: the blocks: %+v %v", what, list, err)
				}
			}
			byKey := func(what string, err error) {
				t.Helper()
				still(what, err, api.ErrByKey)
				if err == nil || !strings.Contains(err.Error(), key) {
					t.Errorf("%s: the answer does not name the key: %v", what, err)
				}
			}

			// The login goes over from bob.brown to alice.adams.
			block()
			r.setDirAttr(t, bobDN, "uid", "b.brown")
			r.setDirAttr(t, aliceDN, "uid", "bob.brown")
			byKey("the login somebody else has", lift("bob.brown"))
			byKey("the login somebody else has, in capitals", lift("BOB.BROWN"))
			if err := lift("b.brown"); err != nil {
				t.Errorf("the present login: %v", err)
			}
			r.setDirAttr(t, aliceDN, "uid", "alice.adams")
			r.setDirAttr(t, bobDN, "uid", "bob.brown")

			// The DN goes over to a newcomer; the login stays.
			block()
			r.move(t, bobDN, bobMoved, true)
			byKey("the DN somebody else has", lift(bobDN))
			if err := lift(bobMoved); err != nil {
				t.Errorf("the present DN: %v", err)
			}
			r.remove(t, bobDN)
			r.move(t, bobMoved, bobDN, false)

			// The entry is gone, and the login names nobody.
			block()
			attrs := r.dc.Dir.Lookup(bobDN).Clone().Attrs
			r.remove(t, bobDN)
			byKey("a login nobody has", lift("bob.brown"))
			still("another login nobody has", lift("nobody.here"), api.ErrNotFound)
			if err := lift(strings.ToUpper(key)); err != nil {
				t.Errorf("the key: %v", err)
			}
			r.upsert(t, &testdir.Entry{DN: bobDN, Attrs: attrs})

			// The directory does not answer.
			block()
			r.dc.Kill()
			err := lift("bob.brown")
			still("the directory is down", err, api.ErrUnavailable)
			if err == nil || !strings.Contains(err.Error(), key) {
				t.Errorf("the directory is down: the answer does not name the key: %v", err)
			}
			if err := lift(key); err != nil {
				t.Errorf("the key while the directory is down: %v", err)
			}
		})
	}
}
