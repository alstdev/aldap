//go:build integration

package main

import (
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/cfgstore"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/secret"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// TestStage38o_WithoutIdentifier is TESTING.md 671 on a running core: a person
// whose entry has no identifier signs in to no application, to no page and to
// no admin panel, by the right password, and has the records again once the
// entry has the identifier; the overview counts such entries.
func TestStage38o_WithoutIdentifier(t *testing.T) {
	const frankDN, frankOwn = "CN=Frank Foster,OU=Office,DC=test,DC=aldap", "S3CR3T-own-Passw0rd-f31"
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			if kind == "generic" {
				genericEnv(t)
			}
			t.Setenv("ALDAP_RATELIMIT_NEGATIVE_CACHE_TTL", "1ms")
			p := startPage(t, "")
			read := func() {
				t.Helper()
				p.r.syncCopy(t)
				n := strings.Count(p.r.logs.String(), "administrator selection synced")
				p.r.d.state.vault.adminKick <- struct{}{}
				waitFor(t, func() bool { return strings.Count(p.r.logs.String(), "administrator selection synced") > n })
			}
			if kind == "generic" {
				p.r.genericUsers(t)
				p.r.setDirAttr(t, "CN=Directors,CN=Users,DC=test,DC=aldap", "member", frankDN)
				read()
			}
			// An administrator of a generic directory is named by the DN.
			frank := map[string]string{"ad": "frank.foster", "generic": frankDN}[kind]
			key := p.r.keyOf(t, kind, bobDN)
			p.r.setOwnPassword(t, "bob.brown", bobsOwn)
			p.r.setOwnPassword(t, "frank.foster", frankOwn)
			p.connect2FA(t, frank)

			signsIn := func(when string) {
				t.Helper()
				if err := p.r.userBind(t, "bob.brown", bobsOwn); err != nil {
					t.Errorf("%s, application with a copy: %v", when, err)
				}
				if err := p.r.plainBind(t, "bob.brown", "bob.brown-pass"); err != nil {
					t.Errorf("%s, application without a copy: %v", when, err)
				}
				p.pageSignIn(t, "bob.brown", bobsOwn)
				if admins, err := p.ctl.Admins(); err != nil || !slices.ContainsFunc(admins, func(a webapi.Admin) bool { return a.Account == frank }) {
					t.Errorf("%s, the administrators: %+v, %v", when, admins, err)
				}
			}
			signsIn("with an identifier")
			if status, _ := p.signIn(t, frank, consolePass(frank)); status != http.StatusOK {
				t.Errorf("admin panel at first: %d", status)
			}
			if told := p.r.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts at first: %+v", told)
			}

			attr := identity.Of(kind).Attr()
			ids := map[string][]string{}
			for _, dn := range []string{bobDN, frankDN} {
				e := p.r.dc.Dir.Lookup(dn).Clone()
				ids[dn] = e.Get(attr)
				e.Set(attr)
				p.r.upsert(t, e)
			}
			read()
			for app, c := range map[string]struct {
				bind func(*testing.T, string, string) error
				pw   string
			}{"app": {p.r.userBind, bobsOwn}, "plain": {p.r.plainBind, "bob.brown-pass"}} {
				if err := c.bind(t, "bob.brown", c.pw); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Errorf("%s: %v", app, err)
				}
				waitFor(t, func() bool {
					return len(p.events(events.BindFail, func(e events.Record) bool {
						return e.Profile == app && e.Account == "bob.brown" && e.Reason == webapi.ReasonNoID
					})) == 1
				})
			}
			status, body, _ := p.pageLogin(t, "bob.brown", bobsOwn)
			p.pageRefused(t, "user page", "bob.brown", status, body, webapi.ReasonNoID)
			_, unknown, _ := p.pageLogin(t, "nobody.here", bobsOwn)
			if body != unknown {
				t.Errorf("the page tells such a person from an unknown name: %q and %q", body, unknown)
			}
			status, _ = p.signIn(t, frank, consolePass(frank))
			p.refused(t, "admin panel", frank, status, webapi.ReasonNoID)
			if err := p.r.plainBind(t, "alice.adams", "alice.adams-pass"); err != nil {
				t.Errorf("somebody else: %v", err)
			}
			// frank.foster is the one administrator: a member of the group
			// without an identifier (rule 8).
			if told := p.r.recordAlerts(); len(told) != 2 || told[0].Reason != api.RecordsNoKey || told[0].Object != "ad" || told[0].Accounts != 2 || len(told[0].Names) != 0 || told[0].Since.IsZero() || !told[0].Since.Equal(p.r.recordAlerts()[0].Since) ||
				told[1].Reason != api.RecordsAdmins || told[1].Accounts != 1 || told[1].Since.IsZero() {
				t.Errorf("alerts: %+v", told)
			}
			if !hasKey(t, p.r.d.state.vault.st, store.BucketPasswords, key) {
				t.Error("the records are gone")
			}

			for dn, id := range ids {
				e := p.r.dc.Dir.Lookup(dn).Clone()
				e.Set(attr, id...)
				p.r.upsert(t, e)
			}
			read()
			signsIn("with the identifier again")
			if told := p.r.recordAlerts(); len(told) != 0 {
				t.Errorf("alerts at the end: %+v", told)
			}
		})
	}
}

// TestStage38o_FormerStore is TESTING.md 675 on a running core: a store with
// records under the keys of a former version works with Active Directory; a
// configuration with a directory of kind = "generic" is refused, at a reload
// without any change for the people and at the start, also while the store is
// locked.
func TestStage38o_FormerStore(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	st := openStoreOf(t, k, true)
	if err := st.Put(store.BucketPasswords, identity.UUIDKey("E-1001"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), localApp)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.syncCopy(t)
	r.setOwnPassword(t, "bob.brown", bobsOwn)

	old, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	write := func(text string) {
		t.Helper()
		if err := os.WriteFile(r.path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	people := "filter = \"(objectClass=user)\"\n"
	generic := strings.NewReplacer("[upstream.ad]\n", "[upstream.ad]\nkind = \"generic\"\n", "[profile.app]\n", "[profile.app]\n"+people, "[profile.plain]\n", "[profile.plain]\n"+people).Replace(string(old))
	if generic == string(old) {
		t.Fatal("the configuration has no [upstream.ad]: the test proves nothing")
	}
	write(generic)
	o := r.d.opts
	o.State = r.d.state
	if _, err := reload(t.Context(), r.d, r.path, true, o, nil); err == nil || !strings.Contains(err.Error(), "upstream.ad: "+errFormerKeys.Error()) {
		t.Errorf("reload: %v", err)
	}
	if err := r.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("after the refused reload: %v", err)
	}
	r.stopDaemon()
	srv.SetMode(khtest.Refuse)
	_, err = loadDaemon(r.path, true, daemonOptions{LogOut: io.Discard, EventsOut: io.Discard, Secrets: secret.Default, Argon2: fastArgon, Hostname: "aldap-test"})
	if !errors.Is(err, errFormerKeys) {
		t.Errorf("start with a locked store: %v", err)
	}
	write(string(old))
	srv.SetMode(khtest.Release)
	r = restart(t, r)
	waitFor(t, func() bool { return !r.d.state.vault.Locked() })
	r.syncCopy(t)
	if err := r.userBind(t, "bob.brown", bobsOwn); err != nil {
		t.Errorf("with Active Directory alone again: %v", err)
	}
}

// TestStage38o_IDAttributeOfThePanel is TESTING.md 673: a value of
// id_attribute the admin panel of a former version saved does not stop the
// core and does not apply; it is named with the values that do not, and is
// removed like any of them.
func TestStage38o_IDAttributeOfThePanel(t *testing.T) {
	const key = "upstream.ad.id_attribute"
	l := startLevels(t, "vault", "", "")
	v := l.r.d.state.vault
	if err := v.cfgs.Apply("", []cfgstore.Value{{Key: key, Value: `"uid"`, By: "it"}}, nil); err != nil {
		t.Fatal(err)
	}
	l.reloadFile(t, func(s string) string { return s })
	if got, ok := l.values(t)[key]; !ok || got.Applies || got.By != "it" {
		t.Errorf("the value: %+v, %v", got, ok)
	}
	noticed := func() []webapi.Unapplied {
		t.Helper()
		if n := l.ctl.Console().Notice; n != nil {
			return n.Items
		}
		return nil
	}
	if got := noticed(); len(got) != 1 || got[0].Kind != webapi.UnappliedUnknown || !slices.Equal(got[0].Keys, []string{key}) || got[0].Value != "aldapctl console reset "+key {
		t.Errorf("the notice of the admin panel: %+v", got)
	}
	if err := l.r.userBind(t, "bob.brown", "bob.brown-pass"); ldapCode(err) == ldap.LDAPResultUnavailable {
		t.Errorf("the applications do not work: %v", err)
	}
	if _, err := l.ctl.ResetConsoleValues(api.ResetRequest{Keys: []string{key}}, "it"); err != nil {
		t.Fatal(err)
	}
	if got, ok := l.values(t)[key]; ok || len(noticed()) != 0 {
		t.Errorf("after its removal: %+v, %+v", got, noticed())
	}
}
