//go:build integration

package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/events/schematest"
	"aldap/internal/inactivity"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/testdir"
	"aldap/internal/totp"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// The names of an entry that is made again.
const (
	nameLogin = "login"
	nameUPN   = "UPN"
	nameDN    = "DN"
	hankDN    = "CN=Hank Hill,OU=Office,DC=test,DC=aldap"
)

// again deletes an entry and makes another one, with identifiers and the
// password newcomerPass of its own, which has the names of the former one. It
// returns the DN, the login and the UPN of the new one.
func (r *running) again(t *testing.T, dn string, names ...string) (newDN, login, upn string) {
	t.Helper()
	e := r.dc.Dir.Lookup(dn).Clone()
	r.remove(t, dn)
	login = e.First("sAMAccountName")
	upn = login + "@test.aldap"
	if !slices.Contains(names, nameDN) {
		dn = "CN=Second " + strings.TrimPrefix(dn, "CN=")
	}
	n := &testdir.Entry{DN: dn, Attrs: e.Attrs}
	id := testdir.UUID("again " + dn)
	n.Set("distinguishedName", dn)
	n.Set("entryUUID", id)
	n.Set("objectGUID", strings.ReplaceAll(id, "-", "")[:16])
	n.Set("userPassword", newcomerPass)
	if !slices.Contains(names, nameUPN) {
		upn = "second." + upn
		n.Set("userPrincipalName", upn)
		n.Set("mail", upn)
	}
	if !slices.Contains(names, nameLogin) {
		login = "second." + login
		for _, a := range []string{"sAMAccountName", "uid"} {
			if n.Has(a) {
				n.Set(a, login)
			}
		}
	}
	r.upsert(t, n)
	return dn, login, upn
}

// inactive locks an account for inactivity.
func (p *pageRun) inactive(t *testing.T, key string) {
	t.Helper()
	tr := p.r.d.state.vault.inactive
	for _, after := range []time.Duration{0, 800 * time.Hour} {
		p.b.clk.add(after)
		if _, err := tr.Sweep([]inactivity.Account{{Key: key}}); err != nil {
			t.Fatal(err)
		}
		p.b.clk.add(-after)
	}
	if !tr.LockedKeys()[key] {
		t.Fatal("the account is not locked for inactivity")
	}
}

// enrolled connects 2FA to an account of a copy.
func (p *pageRun) enrolled(t *testing.T, name string) []byte {
	t.Helper()
	secret, err := totp.NewSecret()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.r.d.state.vault.twofa.EnrollTOTP(p.r.ownAccount(t, name), secret, p.stepCode(secret, 0), name, vault.OriginLink); err != nil {
		t.Fatal(err)
	}
	return secret
}

func (p *pageRun) blocked(t *testing.T, name string, until *time.Time) {
	t.Helper()
	if _, err := p.ctl.BlockSet(t.Context(), api.BlockRequest{Account: name, Reason: "left the company", Until: until}, "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
}

// startNamed starts a daemon of the kind with the user page: in the transition
// period of vault, or, with code, with the window in which people connect 2FA
// themselves.
func startNamed(t *testing.T, mode, kind string, code bool) *pageRun {
	t.Helper()
	if kind == "generic" {
		genericEnv(t)
	}
	t.Setenv("ALDAP_RATELIMIT_NEGATIVE_CACHE_TTL", "1ms")
	var p *pageRun
	if code {
		p = startCodePage(t, mode, selfEnroll())
	} else {
		t.Setenv("ALDAP_VAULT_POLICY_INACTIVE_LOCK_AFTER", "720h")
		t.Setenv("ALDAP_VAULT_POLICY_INACTIVE_WARNING", "48h")
		p = startPage(t, stage35aTransition())
	}
	if kind == "generic" {
		p.r.genericUsers(t)
		p.r.syncCopy(t)
	}
	return p
}

// TestStage38o_NameHeld is TESTING.md 679: an entry with a name of somebody
// else, whom the directory has no more and the core has a record of, signs in
// nowhere, and its password does not go to the directory: in an application
// without a copy, in one with it, on the user page. The admin panel and the API
// say who it was.
func TestStage38o_NameHeld(t *testing.T) {
	own := "Own-Password-Of-Bob-7"
	for _, tt := range []struct {
		name  string
		mode  string
		code  bool
		names []string
		give  func(t *testing.T, p *pageRun)
		has   api.FormerEntry
	}{
		{"block", "vault", false, []string{nameLogin}, func(t *testing.T, p *pageRun) { t.Helper(); p.blocked(t, "bob.brown", nil) }, api.FormerEntry{Blocked: true}},
		{"block, the UPN", "vault", false, []string{nameUPN}, func(t *testing.T, p *pageRun) { t.Helper(); p.blocked(t, "bob.brown", nil) }, api.FormerEntry{Blocked: true}},
		{"block, the DN", "vault", false, []string{nameDN}, func(t *testing.T, p *pageRun) { t.Helper(); p.blocked(t, "bob.brown", nil) }, api.FormerEntry{Blocked: true}},
		{"inactivity", "vault", false, []string{nameLogin, nameUPN, nameDN}, func(t *testing.T, p *pageRun) { t.Helper(); p.inactive(t, p.r.ownAccount(t, "bob.brown").Key) }, api.FormerEntry{Inactive: true}},
		{"password", "vault", false, []string{nameLogin, nameDN}, func(t *testing.T, p *pageRun) { t.Helper(); p.r.setOwnPassword(t, "bob.brown", own) }, api.FormerEntry{Password: true}},
		{"2FA, self-enrolment", "vault", true, []string{nameLogin}, func(t *testing.T, p *pageRun) { t.Helper(); p.enrolled(t, "bob.brown") }, api.FormerEntry{TOTP: true}},
		{"2FA, self-enrolment, proxy", "proxy", true, []string{nameLogin, nameUPN, nameDN}, func(t *testing.T, p *pageRun) { t.Helper(); p.enrolled(t, "bob.brown") }, api.FormerEntry{TOTP: true}},
		{"block, proxy", "proxy", true, []string{nameDN}, func(t *testing.T, p *pageRun) { t.Helper(); p.blocked(t, "bob.brown", nil) }, api.FormerEntry{Blocked: true}},
	} {
		for _, kind := range bothKinds {
			if kind == "generic" && slices.Equal(tt.names, []string{nameUPN}) {
				continue // mail does not tell people apart in a generic directory
			}
			t.Run(tt.name+"/"+kind, func(t *testing.T) {
				p := startNamed(t, tt.mode, kind, tt.code)
				former := p.r.keyOf(t, kind, bobDN)
				tt.give(t, p)
				dn, login, upn := p.r.again(t, bobDN, tt.names...)
				key := p.r.keyOf(t, kind, dn)

				// The application without a copy reads the entry itself.
				p.r.dc.ResetCalls()
				if err := p.r.plainBind(t, upn, newcomerPass); err == nil {
					t.Error("the application without a copy lets the new account in")
				}
				waitEvents(t, p.r, "refused bind", events.BindFail, func(e events.Record) bool {
					return e.Reason == string(upstream.ReasonNameHeld) && e.Profile == "plain"
				})
				p.r.syncCopy(t)
				if err := p.r.userBind(t, login, newcomerPass); err == nil {
					t.Error("the application with a copy lets the new account in")
				}
				if res := search(t, p.r.clientConn(t), tUsersDN, "(objectClass=*)"); slices.ContainsFunc(res.Entries, func(e *ldap.Entry) bool { return strings.EqualFold(e.GetAttributeValue("sAMAccountName"), login) }) {
					t.Error("the application sees the account")
				}
				status, body, l, _ := p.codeLogin(t, login, newcomerPass, "")
				p.pageRefused(t, "the page", login, status, body, webapi.ReasonNameHeld)
				if l.Session != "" {
					t.Error("the page is open")
				}
				p.r.wentTo(t, false, "")

				if evs := p.events(events.AccountHeld, nil); len(evs) != 1 || evs[0].Account != login || evs[0].Data["reason"] != events.HeldName || evs[0].Data["upstream"] != "ad" {
					t.Errorf("events: %+v", evs)
				}
				if a := p.r.recordAlerts(); len(a) != 1 || a[0].Reason != api.RecordsNameHeld || a[0].Accounts != 1 || !slices.Equal(a[0].Names, []string{login}) {
					t.Errorf("alerts: %+v", a)
				}
				list, err := p.ctl.HeldNames()
				if err != nil || len(list) != 1 || list[0].Key != key || list[0].DN != dn || list[0].Account != login || list[0].Upstream != "ad" || len(list[0].Former) != 1 {
					t.Fatalf("who waits: %+v %v", list, err)
				}
				f := list[0].Former[0]
				if f.Key != former || f.Account != "bob.brown" || f.Unasked || f.Erased ||
					f.Blocked != tt.has.Blocked || f.Inactive != tt.has.Inactive || f.Password != tt.has.Password || f.TOTP != tt.has.TOTP {
					t.Errorf("the former entry: %+v, want %+v", f, tt.has)
				}
				if f.Blocked && f.Reason != "left the company" {
					t.Errorf("the reason of the block: %q", f.Reason)
				}
				// Somebody without such a name signs in as before.
				if err := p.r.plainBind(t, "dan.davis@test.aldap", "dan.davis-pass"); err != nil {
					t.Errorf("somebody else: %v", err)
				}
			})
		}
	}
}

// TestStage38o_AdminNameHeld is TESTING.md 679: an administrator whose entry
// was made again does not open the admin panel with the 2FA of the former one.
func TestStage38o_AdminNameHeld(t *testing.T) {
	for _, mode := range []string{"vault", "proxy"} {
		t.Run(mode, func(t *testing.T) {
			p := startPanel(t, mode, "")
			p.connect2FA(t, "alice.adams")
			if mode == "vault" {
				p.r.setOwnPassword(t, "alice.adams", "Own-Password-Of-Alice-7")
			}
			p.r.again(t, aliceDN, nameLogin, nameUPN, nameDN)
			key := p.r.keyOf(t, "ad", aliceDN)
			p.r.syncCopy(t)
			p.r.readAdmins(t)
			if !p.r.d.state.vault.names.held(key) {
				t.Fatal("the new entry of the administrator does not wait")
			}
			p.r.dc.ResetCalls()
			for _, pw := range []string{newcomerPass, "Own-Password-Of-Alice-7"} {
				status, _ := p.signIn(t, "alice.adams", pw)
				p.refused(t, "the admin panel", "alice.adams", status, webapi.ReasonNameHeld)
			}
			p.r.wentTo(t, false, "")
		})
	}
}

// graceDN is somebody of the fixture the tests give a record.
const graceDN = "CN=Grace Green,OU=Office,DC=test,DC=aldap"

// TestStage38o_NameDecided is TESTING.md 680. «Same person» writes the block
// with its reason and its end and the lock for inactivity under the new key;
// the password of Insigno passes with a link alone, and until then the password
// of the directory opens nothing. «Other person» gives nothing of the former
// entry, and shows nothing of it.
func TestStage38o_NameDecided(t *testing.T) {
	const own, renewed = "Own-Password-Of-Bob-7", "Renewed-Password-Of-Bob-7"
	for _, kind := range bothKinds {
		t.Run(kind, func(t *testing.T) {
			p := startNamed(t, "vault", kind, false)
			v := p.r.d.state.vault
			until := p.b.clk.now().Add(30 * 24 * time.Hour)
			p.blocked(t, "bob.brown", &until)
			for _, name := range []string{"bob.brown", "grace.green"} {
				p.r.setOwnPassword(t, name, own)
			}
			p.enrolled(t, "grace.green")
			p.inactive(t, p.r.ownAccount(t, "hank.hill").Key)
			was, keys := map[string]string{}, map[string]string{}
			for name, dn := range map[string]string{"bob.brown": bobDN, "hank.hill": hankDN, "grace.green": graceDN} {
				was[name] = p.r.keyOf(t, kind, dn)
				now, _, _ := p.r.again(t, dn, nameLogin, nameUPN)
				keys[name] = p.r.keyOf(t, kind, now)
			}
			p.r.syncCopy(t)
			if list, err := p.ctl.HeldNames(); err != nil || len(list) != 3 {
				t.Fatalf("who waits: %+v %v", list, err)
			}

			sess := p.rescue(t)
			var done api.NamesDecided
			status, raw := p.do(t, http.MethodPost, "held-names", sess, api.NameDecision{As: api.NameSame, Names: []api.NamePair{{Key: keys["bob.brown"], Former: was["bob.brown"]}, {Key: keys["hank.hill"]}}}, &done)
			want(t, "same person", status, raw, http.StatusOK, "")
			if len(done.Decided) != 2 || len(done.Waiting) != 0 || !slices.Equal(done.Links, []string{keys["bob.brown"]}) {
				t.Errorf("decided: %s", raw)
			}
			blocks, err := p.ctl.Blocks()
			i := slices.IndexFunc(blocks, func(b api.Block) bool { return b.Key == keys["bob.brown"] })
			if err != nil || len(blocks) != 2 || i < 0 {
				t.Fatalf("blocks: %+v %v", blocks, err)
			}
			if b := blocks[i]; b.Reason != "left the company" || b.Until == nil || !b.Until.Equal(until) || b.Account != "bob.brown" || b.By != sess.Account || b.Source != api.BlockSourcePanel {
				t.Errorf("the block under the new key: %+v", b)
			}
			if !v.inactive.LockedKeys()[keys["hank.hill"]] {
				t.Error("the lock for inactivity did not pass")
			}
			if evs := p.events(events.AccountAdmitted, nil); len(evs) != 2 || evs[0].Data["as"] != events.AdmittedSame || evs[0].Data["by"] != sess.Account {
				t.Errorf("events: %+v", evs)
			}
			for _, name := range []string{"bob.brown", "hank.hill"} {
				if err := p.r.userBind(t, name, newcomerPass); err == nil {
					t.Errorf("%s signs in with the block or the lock", name)
				}
			}
			if err := p.ctl.BlockRemove(t.Context(), keys["bob.brown"], "admin", api.BlockSourceAPI, "admin"); err != nil {
				t.Fatal(err)
			}
			p.r.dc.ResetCalls()
			for _, pw := range []string{newcomerPass, own} {
				if err := p.r.userBind(t, "bob.brown", pw); err == nil {
					t.Errorf("the application without a link: %s opens it", pw)
				}
				if status, _, _ := p.pageLogin(t, "bob.brown", pw); status != http.StatusUnauthorized {
					t.Errorf("the user page without a link: %s: %d", pw, status)
				}
			}
			p.r.wentTo(t, false, "")
			p.r.setOwnPassword(t, "bob.brown", renewed)
			if err := p.r.userBind(t, "bob.brown", renewed); err != nil {
				t.Errorf("the password of the link: %v", err)
			}
			if v.names.linkOnly(keys["bob.brown"]) {
				t.Error("the account still needs a link")
			}

			// Another person: from aldapctl.
			if _, err := p.ctl.DecideNames(t.Context(), api.NameDecision{As: api.NameOther, Names: []api.NamePair{{Key: keys["grace.green"]}}}, "ops", api.BlockSourceCLI); err != nil {
				t.Fatal(err)
			}
			if err := p.r.userBind(t, "grace.green", newcomerPass); err != nil {
				t.Errorf("another person signs in as somebody new: %v", err)
			}
			if err := p.r.userBind(t, "grace.green", own); err == nil {
				t.Error("the password of the former entry opens the account of another person")
			}
			a := p.r.ownAccount(t, "grace.green")
			for what, has := range map[string]func(string) (bool, error){"a password of Insigno": v.twofa.Has, "2FA": v.twofa.TOTPEnrolled} {
				if ok, err := has(a.Key); err != nil || ok || a.Key != keys["grace.green"] {
					t.Errorf("another person has %s (%v)", what, err)
				}
				if ok, err := has(was["grace.green"]); err != nil || !ok {
					t.Errorf("the former entry lost %s (%v)", what, err)
				}
			}
			copied, err := p.r.d.copyData(t.Context(), v, &privacy.Request{Key: a.Key, Account: a.Name})
			if err != nil || copied.LinkOnly || copied.HeldSince != nil || len(copied.Blocks) != 0 {
				t.Errorf("the copy of the data of another person: %+v %v", copied, err)
			}
			if list, err := p.ctl.HeldNames(); err != nil || len(list) != 0 || len(p.r.recordAlerts()) != 0 {
				t.Errorf("who waits after the decisions: %+v %v", list, err)
			}
			if _, err := p.ctl.DecideNames(t.Context(), api.NameDecision{As: api.NameSame, Names: []api.NamePair{{Key: keys["grace.green"]}}}, "ops", api.BlockSourceCLI); !errors.Is(err, api.ErrNotWaiting) {
				t.Errorf("decided again: %v", err)
			}
			schematest.Check(t, p.events("", nil)...)
		})
	}
}

// restoreStore puts the copy backup in the place of the store of a daemon that
// is not running.
func (r *running) restoreStore(t *testing.T, backup []byte) {
	t.Helper()
	files := restoreBackup(t, bytes.NewReader(backup))
	old, err := filepath.Glob(filepath.Join(r.d.cfg.Store.Dir, "*.db"))
	if err != nil || len(old) == 0 {
		t.Fatalf("the store: %q %v", old, err)
	}
	for _, f := range old {
		if err := os.Rename(filepath.Join(files, filepath.Base(f)), f); err != nil {
			t.Fatal(err)
		}
	}
}

// TestStage38o_NameDecidedRestore is TESTING.md 680: the block a decision wrote
// is in force after the restore of a copy of the store made before it.
func TestStage38o_NameDecidedRestore(t *testing.T) {
	seals := t.TempDir()
	p := startPageWith(t, stage35aTransition(), fmt.Sprintf("[privacy]\nseal_dir = %q\n", seals))
	p.blocked(t, "bob.brown", nil)
	dn, _, _ := p.r.again(t, bobDN, nameLogin)
	key := p.r.keyOf(t, "ad", dn)
	p.r.syncCopy(t)
	p.r.d.state.vault.ended.pass()
	backup := backupOf(t, p.r)
	if _, err := p.ctl.DecideNames(t.Context(), api.NameDecision{As: api.NameSame, Names: []api.NamePair{{Key: key}}}, "ops", api.BlockSourceCLI); err != nil {
		t.Fatal(err)
	}
	p.r.stopDaemon()
	if lines := endedLines(t, seals); !slices.Contains(lines, "blocked "+key) {
		t.Errorf("the list of closed accesses: %q", lines)
	}
	p.r.restoreStore(t, backup.Bytes())
	r := restart(t, p.r)
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	r.d.state.vault.ended.pass()
	blocks, err := r.controller().Blocks()
	if err != nil || !slices.ContainsFunc(blocks, func(b api.Block) bool { return b.Key == key && b.Source == dirstate.SourceRestore }) {
		t.Errorf("blocks after the restore: %+v %v", blocks, err)
	}
	if err := r.userBind(t, "bob.brown", newcomerPass); err == nil {
		t.Error("signs in after the restore")
	}
}

// TestStage38o_NameNotHeld is TESTING.md 681: somebody whose name belonged to
// an entry that is in the directory, disabled or outside the application, does
// not wait, with a copy and without one. Who got the name later waits, however
// often the entry was renamed before.
func TestStage38o_NameNotHeld(t *testing.T) {
	for _, kind := range bothKinds {
		for _, copied := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/copy %v", kind, copied), func(t *testing.T) {
				p := startNamed(t, "vault", kind, false)
				v := p.r.d.state.vault
				p.blocked(t, "bob.brown", nil)
				p.r.setOwnPassword(t, "dan.davis", "Own-Password-Of-Dan-7")
				logins := func(dn, login string) {
					t.Helper()
					for _, a := range []string{"sAMAccountName", "uid"} {
						if p.r.dc.Dir.Lookup(dn).Has(a) {
							p.r.setDirAttr(t, dn, a, login)
						}
					}
					p.r.setDirAttr(t, dn, "userPrincipalName", login+"@test.aldap")
					p.r.setDirAttr(t, dn, "mail", login+"@test.aldap")
				}
				look := func(login, pw string) error {
					t.Helper()
					if copied {
						p.r.syncCopy(t)
						return p.r.userBind(t, login, pw)
					}
					return p.r.plainBind(t, login+"@test.aldap", pw)
				}
				// The login of bob goes to hank, that of dan to grace. Bob is in
				// the directory outside the applications, dan is disabled.
				logins(bobDN, "b.brown")
				p.r.attr(t, bobDN, "objectClass", "top", "person")
				logins(hankDN, "bob.brown")
				logins(danDN, "d.davis")
				p.r.setDirAttr(t, danDN, "userAccountControl", "514")
				logins(graceDN, "dan.davis")
				for login, pw := range map[string]string{"bob.brown": "hank.hill-pass", "dan.davis": "grace.green-pass"} {
					if err := look(login, pw); err != nil {
						t.Errorf("%s, whose name belonged to an entry that is there: %v", login, err)
					}
				}
				if v.names.holds.Any() {
					t.Errorf("somebody waits: %+v", v.names.holds.List())
				}

				// The entry of bob is deleted: hank has had the name before that.
				p.r.remove(t, bobDN)
				if err := look("bob.brown", "hank.hill-pass"); err != nil || v.names.holds.Any() {
					t.Errorf("waits because of an entry deleted later: %v", err)
				}
				// A new entry begins with another name and gets a former one of
				// bob afterwards.
				p.r.addPerson(t, "CN=Temp,OU=Office,DC=test,DC=aldap", "temp.person", "4243")
				p.r.attr(t, "CN=Temp,OU=Office,DC=test,DC=aldap", "objectGUID", "a-temp-person-16")
				p.r.attr(t, "CN=Temp,OU=Office,DC=test,DC=aldap", "entryUUID", testdir.UUID("a temp person"))
				if err := look("temp.person", "temp.person-pass"); err != nil {
					t.Errorf("a new account with a name of its own: %v", err)
				}
				logins(hankDN, "hank.hill") // the name is free again
				logins("CN=Temp,OU=Office,DC=test,DC=aldap", "bob.brown")
				if err := look("bob.brown", "temp.person-pass"); err == nil {
					t.Error("a new account signs in with a name it got later, which belonged to somebody blocked")
				}
				if list := v.names.holds.List(); len(list) != 1 || list[0].Key != p.r.keyOf(t, kind, "CN=Temp,OU=Office,DC=test,DC=aldap") {
					t.Errorf("who waits: %+v", list)
				}
			})
		}
	}
}

// TestStage38o_FirstStart is TESTING.md 681: at the first start with the rule
// the people of the kept copies are known. Who has the name a block in force of
// another entry shows waits, as the former version refused them by that block;
// nobody else does.
func TestStage38o_FirstStart(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	r := startDaemonApp(t, k.fileTOML(), localApp+stage35aTransition())
	r.syncCopy(t)
	if _, err := r.controller().BlockSet(t.Context(), api.BlockRequest{Account: "bob.brown", Reason: "left"}, "admin", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	r.setOwnPassword(t, "grace.green", "Own-Password-Of-Grace-7")
	old := r.keyOf(t, "ad", bobDN)
	bob, _, _ := r.again(t, bobDN, nameLogin)
	r.again(t, graceDN, nameLogin, nameUPN, nameDN)
	r.syncCopy(t)
	r.stopDaemon()

	// The store as the former version left it: the copy has both, and nothing
	// of this rule is there.
	st := openStoreOf(t, k, true)
	for _, bucket := range []string{store.BucketNameHeld, store.BucketLogins, "marks"} {
		keys, err := st.Keys(bucket)
		if err == nil && len(keys) == 0 {
			t.Fatalf("nothing in %s: the test proves nothing", bucket)
		}
		if err == nil {
			err = st.DeleteMany(bucket, keys)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	r = restart(t, r)
	w := r.d.state.vault.names
	key := r.keyOf(t, "ad", bob)
	if h, ok := w.holds.Find(key); !ok || len(h.Of) != 1 || h.Of[0].Key != old {
		t.Errorf("who waits: %+v", w.holds.List())
	}
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	r.syncCopy(t)
	if list := w.holds.List(); len(list) != 1 || list[0].Key != key || list[0].Of[0].Unasked {
		t.Errorf("who waits after the directory answered: %+v", list)
	}
	if err := r.userBind(t, "bob.brown", newcomerPass); err == nil {
		t.Error("signs in with a name a block shows")
	}
	if err := r.userBind(t, "grace.green", newcomerPass); err != nil {
		t.Errorf("an account of the kept copy: %v", err)
	}
	// The second start does not take anybody else as known.
	r.stopDaemon()
	r.again(t, danDN, nameLogin)
	r = restart(t, r)
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	if list := r.d.state.vault.names.holds.List(); len(list) != 1 {
		t.Errorf("somebody whose former entry had no records waits: %+v", list)
	}
}
