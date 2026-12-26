package main

// The change of the own password over LDAP: whose it is, and which password
// opened the connection (SPEC §26.4).

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/totp"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

const (
	annNew38f   = "Quiet-Harbor-38f-holder!"
	otherNew38f = "Quiet-Harbor-38f-other!"
)

// userOf is the entry of uid.
func userOf(t *testing.T, r *running, uid string) directory.User {
	t.Helper()
	users, _, err := r.d.state.vault.dir.Users(directory.Query{})
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.UID == uid {
			return u
		}
	}
	t.Fatalf("no user %s", uid)
	return directory.User{}
}

// updateUser changes the entry of uid.
func updateUser(t *testing.T, r *running, uid string, in directory.UserInput) {
	t.Helper()
	if _, err := r.d.state.vault.dir.UpdateUser(userOf(t, r, uid).ID, in, "test"); err != nil {
		t.Fatal(err)
	}
}

// TestStage38f_ChangeWithANameOfAnother: the name a connection was opened
// with comes to another person: the connection stays of the account that
// opened it, and the password of the other person stays.
func TestStage38f_ChangeWithANameOfAnother(t *testing.T) {
	for name, tt := range map[string]struct {
		bind   string
		move   func(t *testing.T, r *running) // ann loses the name, bob gets it
		victim string                         // the login of bob then
		former string                         // of ann
	}{
		"login": {"ann", func(t *testing.T, r *running) {
			t.Helper()
			updateUser(t, r, "ann", directory.UserInput{UID: sptr("ann.second")})
			updateUser(t, r, "bob", directory.UserInput{UID: sptr("ann")})
		}, "ann", "ann.second"},
		"mail address": {"ann@example.org", func(t *testing.T, r *running) {
			t.Helper()
			updateUser(t, r, "ann", directory.UserInput{Mail: sptr("ann.second@example.org")})
			updateUser(t, r, "bob", directory.UserInput{Mail: sptr("ann@example.org")})
		}, "bob", "ann"},
	} {
		t.Run(name, func(t *testing.T) {
			r := changeCore(t).r
			bob := ownKey(t, r, "bob")
			old := boundLDAPS(t, r, r.ldapsAddr, tt.bind, annOwn)
			tt.move(t, r)
			waitFor(t, func() bool { ca, err := r.d.findCopyAccount(tt.bind); return err == nil && ca.acct.Key() == bob })
			// The entry of the other person, by its name.
			if err := replacePassword(old, "cn="+tt.victim+","+ownVirtualUsers, otherNew38f); ldapCode(err) != ldap.LDAPResultInsufficientAccessRights {
				t.Errorf("the entry of the other person: %v", err)
			}
			// Without a name it is the own password.
			if err := passwordModify(old, "", annOwn, annNew38f); err != nil {
				t.Errorf("the own password: %v", err)
			}
			if err := r.userBind(t, tt.former, annNew38f); err != nil {
				t.Errorf("the account that opened the connection: %v", err)
			}
			if err := r.userBind(t, tt.victim, bobOwn28); err != nil {
				t.Errorf("the password of the other person: %v", err)
			}
		})
	}
}

// TestStage38f_ChangeOverAnOldConnection: whatever ends the password that
// opened a connection, or the access of the account, ends the right to set
// a new one over it.
func TestStage38f_ChangeOverAnOldConnection(t *testing.T) {
	past := time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)
	yes := true
	for name, do := range map[string]func(t *testing.T, p *ownPanel) error{
		"renamed": func(t *testing.T, p *ownPanel) error {
			t.Helper()
			updateUser(t, p.r, "ann", directory.UserInput{UID: sptr("ann.second")})
			return nil
		},
		"marked for deletion": func(t *testing.T, p *ownPanel) error {
			t.Helper()
			_, err := p.r.d.state.vault.dir.DeleteUser(userOf(t, p.r, "ann").ID, nil, "test")
			return err
		},
		"disabled": func(t *testing.T, p *ownPanel) error {
			t.Helper()
			updateUser(t, p.r, "ann", directory.UserInput{Disabled: &yes})
			return nil
		},
		"end date passed": func(t *testing.T, p *ownPanel) error {
			t.Helper()
			updateUser(t, p.r, "ann", directory.UserInput{Expires: &past})
			return nil
		},
		"blocked": func(_ *testing.T, p *ownPanel) error {
			_, err := p.r.controller().BlockSet(context.Background(), api.BlockRequest{Account: "ann", Reason: "test"}, "anna.admin", api.BlockSourceAPI, config.RoleAdmin)
			return err
		},
		"another password": func(t *testing.T, p *ownPanel) error {
			t.Helper()
			p.r.setOwnPassword(t, "ann", annNew38f)
			return nil
		},
		"a change required": func(_ *testing.T, p *ownPanel) error {
			return p.r.controller().UserRequireChangeAs(context.Background(), "ann", api.AgeKindMain, "", "anna.admin", config.RoleAdmin)
		},
	} {
		t.Run(name, func(t *testing.T) {
			p := changeCore(t)
			key := ownKey(t, p.r, "ann")
			set, _, err := p.r.d.state.vault.pw.PasswordSetAt(key)
			if err != nil {
				t.Fatal(err)
			}
			old := boundLDAPS(t, p.r, p.r.ldapsAddr, "ann", annOwn)
			if err := do(t, p); err != nil {
				t.Fatal(err)
			}
			waitFor(t, func() bool { return p.r.userBind(t, "ann", annOwn) != nil })
			if err := replacePassword(old, "cn=ann,"+ownVirtualUsers, otherNew38f); err == nil {
				t.Error("the change was taken")
			}
			now, _, err := p.r.d.state.vault.pw.PasswordSetAt(key)
			if err != nil || (name == "another password") == now.Equal(set) {
				t.Errorf("the password was set at %v, before %v: %v", now, set, err)
			}
			if name == "another password" {
				if err := p.r.userBind(t, "ann", annNew38f); err != nil {
					t.Errorf("the password in force: %v", err)
				}
			}
		})
	}
}

// TestStage38f_ChangeNeedsACode: an account with a role in the console or
// with 2FA connected changes its password on the user page, with a code.
func TestStage38f_ChangeNeedsACode(t *testing.T) {
	t.Setenv("ALDAP_WEB_ADMIN_ADMIN_GROUP", ownAdminsDN)
	p := changeCore(t)
	r := p.r
	v := r.d.state.vault
	waitFor(t, func() bool { role, _, err := v.consoleTOTP(ownKey(t, r, "ann")); return err == nil && role })
	refused := func(name, password string) {
		t.Helper()
		c := boundLDAPS(t, r, r.ldapsAddr, name, password)
		if err := passwordModify(c, "", password, otherNew38f); ldapCode(err) != ldap.LDAPResultUnwillingToPerform {
			t.Errorf("%s: %v", name, err)
		}
		if err := r.userBind(t, name, password); err != nil {
			t.Errorf("%s: the password in force: %v", name, err)
		}
	}
	refused("ann", annOwn) // a role, no 2FA yet

	bob := boundLDAPS(t, r, r.ldapsAddr, "bob", bobOwn28)
	if err := passwordModify(bob, "", bobOwn28, annNew38f); err != nil {
		t.Fatalf("without a role and 2FA: %v", err)
	}
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := v.twofa.EnrollTOTP(r.ownAccount(t, "bob"), secret, totp.Code(secret, totp.Step(p.clk.now())), "test", vault.OriginSelf); err != nil {
		t.Fatal(err)
	}
	refused("bob", annNew38f)
}

// TestStage38f_RequiredChangeOfAnImportedPassword: a change required before
// the first sign-in with an imported password holds after it: the user page
// opens the step «New password» only, and applications refuse the old one.
func TestStage38f_RequiredChangeOfAnImportedPassword(t *testing.T) {
	const (
		password = "correct horse battery staple"
		hash     = "{SSHA}axjXroWdrjIVf38p0IUbdYaQZtQBAgMEBQYHCA=="
	)
	p := startAged(t, nil, "", "")
	ctx := context.Background()
	a := p.r.ownAccount(t, "bob.brown")
	if _, err := p.r.d.state.vault.pw.ImportHash(vault.Account{Key: a.Key, Name: "bob.brown"}, hash); err != nil {
		t.Fatal(err)
	}
	if err := p.ctl.UserRequireChangeAs(ctx, "bob.brown", api.AgeKindMain, "", "frank.foster", config.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	refused := func(when string) {
		t.Helper()
		if err := p.r.userBind(t, "bob.brown@test.aldap", password); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
			t.Errorf("%s: an application answers %v", when, err)
		}
	}
	refused("before")
	res, err := p.ctl.PortalSignIn(ctx, webapi.UserCredentials{Name: "bob.brown", Password: password})
	if err != nil || res.Reason != "" || !res.Required || res.Step != webapi.StepSetPassword {
		t.Fatalf("the user page: %+v %v", res, err)
	}
	refused("after")
}

// TestStage38f_ChangeComparesUnderTheLock: the change itself compares the
// password in force with the one that opened the connection: another one set
// after the checks of the request stays.
func TestStage38f_ChangeComparesUnderTheLock(t *testing.T) {
	p := changeCore(t)
	ca, err := p.r.d.findCopyAccount("ann")
	if err != nil {
		t.Fatal(err)
	}
	c := ldapChange{v: p.r.d.state.vault, st: p.r.d.state}
	opened := c.SetAt(ca.acct.Key())
	if _, err := c.ChangeOwn(t.Context(), &ca.acct, []byte(otherNew38f), opened.Add(-time.Second), ""); !errors.Is(err, vault.ErrOtherPassword) {
		t.Errorf("the change of another password: %v", err)
	}
	if err := p.r.userBind(t, "ann", annOwn); err != nil {
		t.Errorf("the password in force: %v", err)
	}
	set, err := c.ChangeOwn(t.Context(), &ca.acct, []byte(otherNew38f), opened, "")
	if err != nil || !set.Equal(c.SetAt(ca.acct.Key())) {
		t.Errorf("the change: %v %v", set, err)
	}
}
