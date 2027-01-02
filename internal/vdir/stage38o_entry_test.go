package vdir

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/profile"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

const (
	aliceMoved = "CN=Alice Adams,OU=Branch,DC=test,DC=aldap"
	strangerPW = "password-of-the-stranger"
)

// newcomer is an entry of somebody else with the DN of alice.adams.
func (f *fixture) newcomer(t *testing.T) *testdir.Entry {
	t.Helper()
	e := f.dc.Dir.Lookup(aliceUp).Clone()
	e.Set(identity.AttrGUID, "the-newcomer-016")
	e.Set(identity.AttrUUID, testdir.UUID("the newcomer"))
	e.Set("sAMAccountName", "alice.adams2")
	e.Set("userPrincipalName", "alice.adams2@test.aldap")
	e.Set("userPassword", strangerPW)
	return e
}

// moveAlice gives the entry of alice.adams another place, or deletes it when
// dn is "".
func (f *fixture) moveAlice(t *testing.T, dn string) {
	t.Helper()
	e := &testdir.Entry{DN: dn, Attrs: f.dc.Dir.Lookup(aliceUp).Clone().Attrs}
	if err := f.dc.Dir.Remove(aliceUp); err != nil {
		t.Fatal(err)
	}
	if dn == "" {
		return
	}
	e.Set("distinguishedName", dn)
	if err := f.dc.Dir.Upsert(e); err != nil {
		t.Fatal(err)
	}
}

// TestStage38o_PasswordOfTheEntry is TESTING.md 676: the directory changed
// after the copy was made. The password goes to the entry with the identifier
// of the person, wherever it lies, once; the entry that has the former DN
// gets no password and opens nothing. Nothing goes anywhere when the entry of
// the person is gone: an application that asks the directory for the name
// finds nobody, and one that knows the person from a copy learns it from the
// identifier.
func TestStage38o_PasswordOfTheEntry(t *testing.T) {
	live := map[string]bool{"directory": true, "directory and 2FA": true}
	apps := map[string]func(t *testing.T) (*fixture, string){
		"directory": func(t *testing.T) (*fixture, string) {
			t.Helper()
			return accessFixture(t, false), ""
		},
		"directory and 2FA": func(t *testing.T) (*fixture, string) {
			t.Helper()
			f, _ := codeFixture(t)
			return f, "111111"
		},
		"transition": func(t *testing.T) (*fixture, string) {
			t.Helper()
			f, fl := localFixture(t)
			fl.until = time.Now().Add(time.Hour)
			return f, ""
		},
		"transition and 2FA": func(t *testing.T) (*fixture, string) {
			t.Helper()
			f, _, _ := pageFixture(t, func(p *config.Profile) { p.SecondFactor = config.SecondFactorTOTP })
			return f, "111111"
		},
	}
	for app, start := range apps {
		for _, tt := range []struct {
			name, to string
			newcomer bool
			pw       string
			reason   upstream.Reason // "" = success
			tried    []string
		}{
			{"moved", aliceMoved, false, alicePW, "", []string{aliceMoved}},
			{"moved, the DN is given again", aliceMoved, true, alicePW, "", []string{aliceMoved}},
			{"moved, the password of the newcomer", aliceMoved, true, strangerPW, upstream.ReasonInvalidPassword, []string{aliceMoved}},
			{"deleted", "", false, alicePW, upstream.ReasonEntryGone, nil},
			{"deleted, the DN is given again", "", true, strangerPW, upstream.ReasonEntryGone, nil},
		} {
			t.Run(app+"/"+tt.name, func(t *testing.T) {
				f, code := start(t)
				key := f.ownKey(t, aliceUp)
				if live[app] && tt.reason == upstream.ReasonEntryGone {
					tt.reason = upstream.ReasonUnknownAccount
				}
				e := f.newcomer(t)
				f.moveAlice(t, tt.to)
				if tt.newcomer {
					if err := f.dc.Dir.Upsert(e); err != nil {
						t.Fatal(err)
					}
				}
				f.dc.ResetCalls()
				res, reason, _ := f.bindAs(t, "alice.adams", tt.pw+code)
				if (res.Code == ldap.LDAPResultSuccess) != (tt.reason == "") || reason != string(tt.reason) {
					t.Errorf("%v, reason %q, want %q", res, reason, tt.reason)
				}
				if tried := f.dc.Tried(); !slices.Equal(tried, tt.tried) {
					t.Errorf("the password went to %q, want %q", tried, tt.tried)
				}
				if tt.reason == "" {
					if ev := f.ev.last(events.BindOK); ev.Data["upstream_dn"] != aliceMoved || ev.Key != key {
						t.Errorf("bind_ok: %q %v", ev.Key, ev.Data)
					}
				}
				if tt.to == "" {
					unknown, _, _ := f.bindAs(t, "nobody.here", tt.pw+code)
					if unknown.Code != res.Code || unknown.Diagnostic != res.Diagnostic {
						t.Errorf("the answer %v tells more than that of an unknown name, %v", res, unknown)
					}
				}
				if tt.reason == upstream.ReasonEntryGone {
					// Counted against the account, like an unknown name: with
					// a limit of one failure the next bind is refused at once.
					f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) { c.NegativeCacheTTL, c.Account.MaxFailures = 0, 1 })
					f.bindAs(t, "alice.adams", tt.pw+code)
					f.dc.ResetCalls()
					if again, _, _ := f.bindAs(t, "alice.adams", tt.pw+code); again.Code == ldap.LDAPResultSuccess || f.dc.Calls().Searches != 0 {
						t.Errorf("again: %v after %d searches", again, f.dc.Calls().Searches)
					}
				}
			})
		}
	}
}

// TestStage38o_EntryUnread: the directory does not tell the entry of the
// person: nothing is sent and the application hears that the directory is
// unavailable, not that the password is wrong.
func TestStage38o_EntryUnread(t *testing.T) {
	f := accessFixture(t, false)
	f.dc.Kill()
	res, reason, _ := f.bindAs(t, "alice.adams", alicePW)
	if res.Code != ldap.LDAPResultUnavailable || reason != string(upstream.ReasonUpstreamError) || len(f.dc.Tried()) != 0 {
		t.Errorf("%v %q, the password went to %q", res, reason, f.dc.Tried())
	}
}

// TestStage38o_BlockOfTheEntry: the blocks are asked about the entry that was
// read from the directory, not about the one of the copy, before the password
// is sent (rule 5). The fake blocks answer by the DN, which tells the two apart.
func TestStage38o_BlockOfTheEntry(t *testing.T) {
	for app, start := range map[string]func(t *testing.T) *fixture{
		"directory": func(t *testing.T) *fixture {
			t.Helper()
			return accessFixture(t, false)
		},
		"transition": func(t *testing.T) *fixture {
			t.Helper()
			f, fl := localFixture(t)
			fl.until = time.Now().Add(time.Hour)
			return f
		},
	} {
		t.Run(app, func(t *testing.T) {
			f := start(t)
			f.moveAlice(t, aliceMoved)
			f.d.o.Blocks = newFakeBlocks(aliceMoved)
			f.dc.ResetCalls()
			res, reason, _ := f.bindAs(t, "alice.adams", alicePW)
			if res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonBlockedLocal) || len(f.dc.Tried()) != 0 {
				t.Errorf("%v %q, the password went to %q", res, reason, f.dc.Tried())
			}
		})
	}
}

// TestStage38o_NameAskedAnew is TESTING.md 677: in an application without a
// copy the directory says at every sign-in whose name it is. The name given
// to somebody else opens the account of its present owner, and a block of
// either holds for that person alone (SPEC §50.2, rule 7).
func TestStage38o_NameAskedAnew(t *testing.T) {
	const name = "alice.adams@test.aldap"
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := without(t, kind)
			alice, bob := f.ownKey(t, aliceUp), f.ownKey(t, bobUp)
			if res, reason, _ := f.bindAs(t, name, "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
				t.Fatalf("the first owner: %v %q", res, reason)
			}
			// The name goes over to bob.brown.
			for _, attr := range []string{"userPrincipalName", "mail"} {
				f.setAttr(t, aliceUp, attr, "a.adams@test.aldap")
				f.setAttr(t, bobUp, attr, name)
			}
			f.dc.ResetCalls()
			if res, reason, _ := f.bindAs(t, name, "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess || f.ev.last(events.BindOK).Key != bob {
				t.Errorf("the present owner: %v %q under the key %q", res, reason, f.ev.last(events.BindOK).Key)
			}
			if _, reason, _ := f.bindAs(t, name, "alice.adams-pass"); reason != string(upstream.ReasonInvalidPassword) {
				t.Errorf("the password of the former owner: %q", reason)
			}
			if tried := f.dc.Tried(); !slices.Equal(tried, []string{bobUp, bobUp}) {
				t.Errorf("the passwords went to %q", tried)
			}
			for key, want := range map[string]upstream.Reason{alice: "", bob: upstream.ReasonBlockedLocal} {
				b := newFakeBlocks()
				b.keys[key] = true
				f.d.o.Blocks = b
				if _, reason, _ := f.bindAs(t, name, "bob.brown-pass"); reason != string(want) {
					t.Errorf("a block of %s: reason %q, want %q", map[string]string{alice: "the former owner", bob: "the present owner"}[key], reason, want)
				}
			}
		})
	}
}

// TestStage38o_NamesSwapped is TESTING.md 677 for 2FA: two people exchange
// their names, and from the first sign-in the directory password goes with the
// code of the person who has the name now.
func TestStage38o_NamesSwapped(t *testing.T) {
	for _, form := range []string{"%s", `TEST\%s`, "%s@test.aldap"} {
		t.Run(form, func(t *testing.T) {
			f, _ := codeFixture(t)
			name := func(s string) string { return strings.Replace(form, "%s", s, 1) }
			if res, reason, _ := f.bindAs(t, name("alice.adams"), alicePW+"111111"); res.Code != ldap.LDAPResultSuccess {
				t.Fatalf("before: %v %q", res, reason)
			}
			for dn, now := range map[string]string{aliceUp: "bob.brown", bobUp: "alice.adams"} {
				f.setAttr(t, dn, "sAMAccountName", now)
				f.setAttr(t, dn, "userPrincipalName", now+"@test.aldap")
			}
			f.dc.ResetCalls()
			if _, reason, _ := f.bindAs(t, name("alice.adams"), "bob.brown-pass222222"); reason != string(upstream.ReasonTOTPNotEnrolled) {
				t.Errorf("the present owner of alice.adams has no 2FA: %q", reason)
			}
			if len(f.dc.Tried()) != 0 {
				t.Errorf("the password went to %q", f.dc.Tried())
			}
			if res, reason, _ := f.bindAs(t, name("bob.brown"), alicePW+"222222"); res.Code != ldap.LDAPResultSuccess || !slices.Equal(f.dc.Tried(), []string{aliceUp}) {
				t.Errorf("alice under her present name: %v %q, the password went to %q", res, reason, f.dc.Tried())
			}
		})
	}
}

// TestStage38o_OutsideTheDirectory is TESTING.md 699: where records of people
// are kept, whoever has no entry under the base_dn of the directory or in the
// application does not sign in, by any form of the name, and the password goes
// nowhere (SPEC §50.2, rule 12).
func TestStage38o_OutsideTheDirectory(t *testing.T) {
	const office = "OU=Office,DC=test,DC=aldap"
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := without(t, kind, func(p *config.Profile) {
				p.Bases, p.Sources, p.Filter = []string{office}, nil, "(objectClass=user)"
				p.UserBind.RequireMembership = false
			})
			ucfg := config.DefaultUpstream()
			ucfg.Kind, ucfg.BaseDN = kind, office
			rules, err := profile.Compile("app", f.cfg, ucfg, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
			if err != nil {
				t.Fatal(err)
			}
			f.d.rules = rules
			f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) { c.NegativeCacheTTL = 0 })
			for _, form := range []string{"alice.adams", `TEST\alice.adams`, "alice.adams@test.aldap"} {
				if res, reason, _ := f.bindAs(t, form, alicePW); res.Code != ldap.LDAPResultSuccess {
					t.Errorf("%s, inside: %v %q", form, res, reason)
				}
			}
			f.moveAlice(t, aliceMoved)
			f.dc.ResetCalls()
			for _, form := range []string{"alice.adams", `TEST\alice.adams`, "alice.adams@test.aldap"} {
				if res, reason, _ := f.bindAs(t, form, alicePW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) {
					t.Errorf("%s, outside: %v %q", form, res, reason)
				}
			}
			if tried := f.dc.Tried(); len(tried) != 0 {
				t.Errorf("the password went to %q", tried)
			}
		})
	}
}

// TestStage38o_NameRemembered: without a store the answer names only the
// limits, and it is remembered: one search for two sign-ins, and the password
// goes under the name that was typed, as before.
func TestStage38o_NameRemembered(t *testing.T) {
	f := newFixture(t, withAppGroup)
	f.keyed(t, "ad")
	f.dc.ResetCalls()
	var searches [2]int64
	for i := range searches {
		before := f.clientSearches()
		if res, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
			t.Fatalf("sign-in %d: %v %q", i, res, reason)
		}
		searches[i] = f.clientSearches() - before
	}
	if searches[1] >= searches[0] {
		t.Errorf("the name is asked again: searches of the two sign-ins: %v", searches)
	}
	if tried := f.dc.Tried(); !slices.Equal(tried, []string{"alice.adams@test.aldap", "alice.adams@test.aldap"}) {
		t.Errorf("the passwords went to %q", tried)
	}
}
