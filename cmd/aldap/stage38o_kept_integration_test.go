//go:build integration

package main

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/store"
	"aldap/internal/testdir"
)

// decide answers for one account that waits.
func (p *pageRun) decide(t *testing.T, as, key, former string) {
	t.Helper()
	out, err := p.ctl.DecideNames(t.Context(), api.NameDecision{As: as, Names: []api.NamePair{{Key: key, Former: former}}}, "ops", api.BlockSourceCLI)
	if err != nil || len(out.Decided) == 0 || len(out.Waiting) != 0 {
		t.Fatalf("decided: %+v %v", out, err)
	}
}

// outsideCopies keeps whoever outside names out of the application with a copy:
// such an account signs in to the one without.
func outsideCopies(t *testing.T) (outside func(p *pageRun, dn string)) {
	t.Helper()
	t.Setenv("ALDAP_RATELIMIT_NEGATIVE_CACHE_TTL", "1ms")
	t.Setenv("ALDAP_PROFILE_APP_FILTER", "(&(objectClass=user)(!(description=contractor)))")
	return func(p *pageRun, dn string) { p.r.attr(t, dn, "description", "contractor") }
}

// pass is the pass of deletion once the time after went by.
func (p *pageRun) pass(after time.Duration) {
	v := p.r.d.state.vault
	p.b.clk.add(after)
	v.passMu.Lock()
	v.passAt = time.Time{}
	v.passMu.Unlock()
	v.plannedTick(context.Background())
}

// TestStage38o_LongerBlock: «same person» gives the new entry the block that
// ends last, whatever block it has already: its own of a few days, or that of
// another former entry, decided in the same answer.
func TestStage38o_LongerBlock(t *testing.T) {
	soon := time.Now().UTC().Truncate(time.Second).Add(48 * time.Hour)
	later := soon.Add(24 * time.Hour)
	for _, tt := range []struct {
		name      string
		bob, dan  *time.Time // the blocks of the former entries
		own       *time.Time
		danToo    bool
		want      time.Time
		ownStands bool
	}{
		{name: "without an end over a short one of its own", own: &soon},
		{name: "a longer one of its own stays", bob: &soon, own: &later, want: later, ownStands: true},
		{name: "two former entries, the short one first", bob: &soon, danToo: true},
		{name: "two former entries, the short one last", dan: &soon, danToo: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := startNamed(t, "vault", "ad", false)
			v := p.r.d.state.vault
			p.blocked(t, "bob.brown", tt.bob)
			if tt.danToo {
				p.blocked(t, "dan.davis", tt.dan)
			}
			dn, login, upn := p.r.again(t, bobDN, nameLogin)
			if tt.danToo {
				p.r.remove(t, danDN)
				upn = "dan.davis@test.aldap"
				p.r.attr(t, dn, "userPrincipalName", upn)
			}
			key := p.r.keyOf(t, "ad", dn)
			p.r.syncCopy(t)
			if h, ok := v.names.holds.Find(key); !ok || (len(h.Of) == 2) != tt.danToo {
				t.Fatalf("who waits: %+v", v.names.holds.List())
			}
			if tt.own != nil {
				if _, err := p.ctl.BlockSet(t.Context(), api.BlockRequest{Account: login, Reason: "on leave", Until: tt.own}, "admin", api.BlockSourceAPI, "admin"); err != nil {
					t.Fatal(err)
				}
			}
			p.decide(t, api.NameSame, key, "")
			b, ok := v.blocks.Find(key)
			if !ok || !b.Until.Equal(tt.want) || (b.Reason == "on leave") != tt.ownStands {
				t.Errorf("the block of the new entry: %v until %v, %q; want until %v", ok, b.Until, b.Reason, tt.want)
			}
			p.r.dc.ResetCalls()
			for what, err := range map[string]error{"an application with a copy": p.r.userBind(t, login, newcomerPass), "one without": p.r.plainBind(t, upn, newcomerPass)} {
				if ldapCode(err) != ldap.LDAPResultInvalidCredentials {
					t.Errorf("%s: %v", what, err)
				}
			}
			p.r.wentTo(t, false, "")
		})
	}
}

// TestStage38o_BlockOfAdministrator: an operator does not lift the block an
// administrator set because «same person» brought an operator's one.
func TestStage38o_BlockOfAdministrator(t *testing.T) {
	p := startNamed(t, "vault", "ad", false)
	v := p.r.d.state.vault
	block := func(login, role string, until *time.Time) {
		t.Helper()
		if _, err := p.ctl.BlockSet(t.Context(), api.BlockRequest{Account: login, Reason: "set by " + role, Until: until}, role, api.BlockSourcePanel, role); err != nil {
			t.Fatal(err)
		}
	}
	block("bob.brown", config.RoleOperator, nil)
	dn, login, upn := p.r.again(t, bobDN, nameLogin)
	key := p.r.keyOf(t, "ad", dn)
	p.r.syncCopy(t)
	until := time.Now().Add(30 * 24 * time.Hour)
	block(login, config.RoleAdmin, &until)
	p.decide(t, api.NameSame, key, "")
	if b, ok := v.blocks.Find(key); !ok || !b.Until.IsZero() || b.Reason != "set by operator" {
		t.Fatalf("the block after the decision: %+v %v", b, ok)
	}
	if err := p.ctl.BlockRemove(t.Context(), key, "oper", api.BlockSourcePanel, config.RoleOperator); !errors.Is(err, api.ErrAdminOnly) {
		t.Errorf("an operator lifts it: %v", err)
	}
	if err := p.r.plainBind(t, upn, newcomerPass); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("sign-in: %v", err)
	}
	if err := p.ctl.BlockRemove(t.Context(), key, "ops", api.BlockSourcePanel, config.RoleAdmin); err != nil {
		t.Errorf("an administrator lifts it: %v", err)
	}
}

// TestStage38o_DecisionKept: a decision holds as long as it is needed. Whoever
// was told apart from a former entry does not wait again because of it: not
// after a long leave, and not in a deployment with a short term.
func TestStage38o_DecisionKept(t *testing.T) {
	const day = 24 * time.Hour
	for _, mode := range []string{"vault", "proxy"} {
		for _, tt := range []struct {
			name  string
			grace string
			leave bool // out of the directory for the term, or there every day
		}{
			{"a long leave", "30", true},
			{"a short term, in the directory every day", "7", false},
		} {
			t.Run(mode+"/"+tt.name, func(t *testing.T) {
				t.Setenv("ALDAP_PRIVACY_GRACE_DAYS", tt.grace)
				p := startNamed(t, mode, "ad", mode == "proxy")
				v := p.r.d.state.vault
				former := p.r.keyOf(t, "ad", bobDN)
				p.blocked(t, "bob.brown", nil)
				dn, login, upn := p.r.again(t, bobDN, nameLogin)
				key := p.r.keyOf(t, "ad", dn)
				p.r.syncCopy(t)
				if !v.names.held(key) {
					t.Fatal("the new entry does not wait")
				}
				p.decide(t, api.NameOther, key, former)
				prune := func() {
					t.Helper()
					if err := v.pruneNames(p.b.clk.now()); err != nil {
						t.Fatal(err)
					}
				}
				if tt.leave {
					e := p.r.dc.Dir.Lookup(dn).Clone()
					p.r.remove(t, dn)
					p.r.syncCopy(t)
					p.b.clk.add(time.Duration(v.graceDays()+10) * day)
					prune()
					p.r.upsert(t, e)
				} else {
					for range v.graceDays() {
						p.b.clk.add(day - time.Minute)
						p.r.syncCopy(t)
					}
					p.b.clk.add(day) // the pass comes before the next copy
					prune()
				}
				if !v.logins.Decided(key, former) {
					t.Error("the decision is forgotten")
				}
				p.r.syncCopy(t)
				if v.names.held(key) {
					t.Error("the account waits for the same decision again")
				}
				if err := p.r.plainBind(t, upn, newcomerPass); err != nil {
					t.Errorf("an application without a copy: %v", err)
				}
				if err := p.r.userBind(t, login, newcomerPass); mode == "vault" && err != nil {
					t.Errorf("an application with a copy: %v", err)
				}
				// Nobody the names of a former entry tell apart from: forgotten.
				if _, err := v.blocks.Forget(former); err != nil {
					t.Fatal(err)
				}
				p.r.remove(t, dn)
				p.r.syncCopy(t)
				p.b.clk.add(time.Duration(v.graceDays()+2) * day)
				prune()
				if names, ok := v.logins.Names(key); ok {
					t.Errorf("the names stay without a need: %q", names)
				}
			})
		}
	}
}

// TestStage38o_DecisionOfErased: a decision holds for an account that was
// erased meanwhile, as long as the former entry has records: nothing but the
// two keys is left of it.
func TestStage38o_DecisionOfErased(t *testing.T) {
	const day = 24 * time.Hour
	for _, tt := range []struct {
		name    string
		decided bool // before the account is erased, or after
	}{{"decided before", true}, {"decided after", false}} {
		t.Run(tt.name, func(t *testing.T) {
			outside := outsideCopies(t)
			p := startCodePage(t, "proxy", dataTerms)
			v := p.r.d.state.vault
			p.b.clk.add(-900 * day)
			former := p.r.keyOf(t, "ad", bobDN)
			p.blocked(t, "bob.brown", nil)
			dn, login, upn := p.r.again(t, bobDN, nameLogin)
			key := p.r.keyOf(t, "ad", dn)
			p.r.syncCopy(t)
			if !v.names.held(key) {
				t.Fatal("the new entry does not wait")
			}
			if tt.decided {
				p.decide(t, api.NameOther, key, former)
				p.connect(t, login, newcomerPass)
			}
			p.pass(0)
			e := p.r.dc.Dir.Lookup(dn).Clone()
			if tt.decided {
				p.r.remove(t, dn)
			} else {
				outside(p, dn) // it waits as long as the entry is there
			}
			p.r.syncCopy(t)
			p.pass(0)
			// The block alone is what is left of the former entry.
			if err := dirstate.DeleteLost(v.st, former); err != nil {
				t.Fatal(err)
			}
			for range 5 {
				p.pass(20 * day)
			}
			if names, _ := v.logins.Names(key); len(names) != 0 || !(nameMemory{v}).Recorded(former) {
				t.Fatalf("names after the term: %q; the former entry has records: %v", names, (nameMemory{v}).Recorded(former))
			}
			if !tt.decided {
				p.decide(t, api.NameOther, key, former)
			}
			p.pass(day)
			if tt.decided {
				p.r.upsert(t, e)
				p.r.syncCopy(t)
			}
			if err := p.r.plainBind(t, upn, newcomerPass); err != nil || v.names.held(key) {
				t.Errorf("after the decision: %v, waits %v", err, v.names.held(key))
			}
			if _, err := v.blocks.Forget(former); err != nil {
				t.Fatal(err)
			}
			p.r.remove(t, dn)
			p.r.syncCopy(t)
			for range 5 {
				p.pass(30 * day)
			}
			if raw, err := v.st.Get(store.BucketLogins, key); err == nil {
				t.Errorf("the decision stays without a need: %s", raw)
			}
		})
	}
}

// TestStage38o_LinkAloneStays: in proxy no copy may tell that somebody signs
// in, so the term does not open 2FA to the password of the directory alone. The
// mark goes with the entry, also when it is all that is kept.
func TestStage38o_LinkAloneStays(t *testing.T) {
	const day = 24 * time.Hour
	for _, tt := range []struct {
		name  string
		comes bool // into the application with 2FA
	}{{"comes into the application with 2FA", true}, {"never does", false}} {
		t.Run(tt.name, func(t *testing.T) {
			outside := outsideCopies(t)
			p := startCodePage(t, "proxy", selfEnroll()+dataTerms)
			v := p.r.d.state.vault
			p.b.clk.add(-400 * day)
			p.connect(t, "bob.brown", "bob.brown-pass")
			dn, login, upn := p.r.again(t, bobDN, nameLogin)
			key := p.r.keyOf(t, "ad", dn)
			outside(p, dn)
			p.r.syncCopy(t)
			if err := p.r.plainBind(t, upn, newcomerPass); err == nil || !v.names.held(key) {
				t.Fatalf("the new entry does not wait: %v", err)
			}
			p.decide(t, api.NameSame, key, "")
			p.pass(0)
			for range 20 {
				p.pass(5 * day)
				if err := p.r.plainBind(t, upn, newcomerPass); err != nil {
					t.Fatalf("an application without a copy: %v", err)
				}
			}
			if !v.names.linkOnly(key) {
				t.Error("the mark went before the entry")
			}
			if tt.comes {
				p.r.attr(t, dn, "description", "staff")
				p.r.syncCopy(t)
				if status, body, _, _ := p.codeLogin(t, login, newcomerPass, ""); status != http.StatusUnauthorized {
					t.Errorf("2FA without a link: %d %s", status, body)
				}
			}
			p.r.remove(t, dn)
			p.r.syncCopy(t)
			for range 5 {
				p.pass(30 * day)
			}
			if v.names.linkOnly(key) {
				t.Error("the mark stays after the entry")
			}
		})
	}
}

// TestStage38o_BlockOfUnseen: a block of somebody no copy ever had keeps what
// the directory is asked about the entry by, so it goes after the entry.
func TestStage38o_BlockOfUnseen(t *testing.T) {
	const (
		day   = 24 * time.Hour
		oldDN = "CN=Old Person,OU=Office,DC=test,DC=aldap"
	)
	genericEnv(t)
	p := startCodePage(t, "vault", dataTerms+"[profile.plain.cache]\nmode = \"replica\"\n")
	p.r.genericUsers(t)
	v := p.r.d.state.vault
	p.b.clk.add(-900 * day)
	p.r.addPerson(t, oldDN, "old.person", "7777")
	p.r.setDirAttr(t, oldDN, "entryUUID", testdir.UUID("old person"))
	p.r.attr(t, oldDN, "objectClass", "top") // in the directory, in no copy
	key := p.r.keyOf(t, "generic", oldDN)
	sync := func() {
		t.Helper()
		p.r.syncCopy(t)
		p.r.syncProfile(t, "plain")
	}
	sync()
	p.blocked(t, "old.person", nil)
	if _, ok := v.logins.Names(key); ok {
		t.Fatal("the names of the account are known")
	}
	p.pass(0)
	for range 5 {
		p.pass(30 * day)
	}
	if _, ok := v.blocks.Find(key); !ok {
		t.Error("the block went before the entry")
	}
	p.r.remove(t, oldDN)
	sync()
	for range 5 {
		p.pass(30 * day)
	}
	if b, ok := v.blocks.Find(key); ok {
		t.Errorf("the block stays after the entry: %+v", b)
	}
}

// TestStage38o_BlockOfErased: somebody with a block is erased while the entry
// is still in the directory. The names go at once; the identifier stays with
// the block, so the block goes too when the entry does.
func TestStage38o_BlockOfErased(t *testing.T) {
	const day = 24 * time.Hour
	for _, mode := range []string{"vault", "proxy"} {
		for _, kind := range bothKinds {
			t.Run(mode+"/"+kind, func(t *testing.T) {
				if kind == "generic" {
					genericEnv(t)
				}
				p := startCodePage(t, mode, dataTerms+"[profile.plain.cache]\nmode = \"replica\"\n")
				if kind == "generic" {
					p.r.genericUsers(t)
				}
				sync := func() {
					t.Helper()
					p.r.syncCopy(t)
					p.r.syncProfile(t, "plain")
				}
				sync()
				v := p.r.d.state.vault
				p.b.clk.add(-900 * day)
				key := p.r.keyOf(t, kind, bobDN)
				p.connect(t, "bob.brown", "bob.brown-pass")
				p.blocked(t, "bob.brown", nil)
				p.pass(0)
				p.r.attr(t, bobDN, "objectClass", "top", "person") // out of the copies, not out of the directory
				sync()
				eventually(t, "record of the lost access", func() bool {
					_, ok, err := dirstate.LoadLost(v.st, key)
					return err == nil && ok
				})
				p.pass(0)
				p.pass(day)
				for range 6 {
					p.pass(20 * day)
				}
				erased := func() int { return len(p.events(events.DataAnonymised, nil)) }
				if n := erased(); n != 1 {
					t.Errorf("erased %d times while the entry is there", n)
				}
				if _, ok := v.blocks.Find(key); !ok {
					t.Error("the block went before the entry")
				}
				if names, _ := v.logins.Names(key); len(names) != 0 || len(v.logins.Of(key)) != 0 {
					t.Errorf("the names stay: %q", names)
				}
				p.r.remove(t, bobDN)
				sync()
				for range 6 {
					p.pass(30 * day)
				}
				if b, ok := v.blocks.Find(key); ok {
					t.Errorf("the block stays after the entry: %+v", b)
				}
				if raw, err := v.st.Get(store.BucketLogins, key); err == nil {
					t.Errorf("the identifier stays after the block: %s", raw)
				}
			})
		}
	}
}

// TestStage38o_FormerElsewhere: the former holder of a name is looked for in
// every part of the directory an application reads, not only in that of the
// application somebody signs in to. Two people who are both there do not wait.
func TestStage38o_FormerElsewhere(t *testing.T) {
	const (
		olgaDN  = "CN=Olga Owens,OU=Branch,DC=test,DC=aldap"
		otherDN = "CN=Another Olga,OU=Office,DC=test,DC=aldap"
		mail    = "another.olga@test.aldap"
	)
	for _, tt := range []struct {
		name string
		gone bool
	}{{"both are there", false}, {"the former one is gone", true}} {
		t.Run(tt.name, func(t *testing.T) {
			// [profile.plain] reads base_dn alone; [profile.app] the branch too.
			t.Setenv("ALDAP_UPSTREAM_AD_BASE_DN", "OU=Office,DC=test,DC=aldap")
			p := startNamed(t, "vault", "generic", false)
			v := p.r.d.state.vault
			p.blocked(t, "olga.owens", nil)
			p.r.addPerson(t, otherDN, "olga.owens", "7777")
			p.r.setDirAttr(t, otherDN, "entryUUID", testdir.UUID("another olga"))
			p.r.setDirAttr(t, otherDN, "mail", mail)
			p.r.setDirAttr(t, otherDN, "userPrincipalName", mail)
			if tt.gone {
				p.r.remove(t, olgaDN)
			}
			key := p.r.keyOf(t, "generic", otherDN)
			if err := p.r.plainBind(t, mail, "olga.owens-pass"); (err != nil) != tt.gone {
				t.Errorf("the application without a copy: %v", err)
			}
			if v.names.held(key) != tt.gone {
				t.Errorf("who waits: %+v", v.names.holds.List())
			}
			p.r.syncCopy(t)
			if v.names.held(key) != tt.gone {
				t.Errorf("who waits after a copy: %+v", v.names.holds.List())
			}
		})
	}
}

// TestStage38o_WaitingStays: somebody waits whom an application without a copy
// alone lets in, so no copy tells that the person is there. The wait ends
// neither with the term nor with the records of the former entry.
func TestStage38o_WaitingStays(t *testing.T) {
	const day = 24 * time.Hour
	outside := outsideCopies(t)
	p := startCodePage(t, "proxy", dataTerms)
	v := p.r.d.state.vault
	p.b.clk.add(-400 * day)
	former := p.r.keyOf(t, "ad", bobDN)
	p.connect(t, "bob.brown", "bob.brown-pass")
	dn, _, upn := p.r.again(t, bobDN, nameLogin)
	outside(p, dn)
	p.r.syncCopy(t)
	key := p.r.keyOf(t, "ad", dn)
	waits := func(when string) {
		t.Helper()
		p.r.dc.ResetCalls()
		if err := p.r.plainBind(t, upn, newcomerPass); ldapCode(err) != ldap.LDAPResultInvalidCredentials || !v.names.held(key) {
			t.Errorf("%s: %v, waits %v", when, err, v.names.held(key))
		}
		p.r.wentTo(t, false, "")
	}
	waits("at first")
	p.pass(0)
	for range 8 {
		p.pass(30 * day)
	}
	if (nameMemory{v}).Recorded(former) {
		t.Fatal("the records of the former entry stay")
	}
	waits("after the term of both")
	p.r.remove(t, dn)
	p.r.syncCopy(t)
	for range 4 {
		p.pass(30 * day)
	}
	if v.names.held(key) {
		t.Error("who is gone still waits")
	}
}

// TestStage38o_WaitingErased: somebody who waits and whom no copy ever had is
// erased by the term like anybody else, once the entry is gone.
func TestStage38o_WaitingErased(t *testing.T) {
	const day = 24 * time.Hour
	p := startCodePage(t, "proxy", dataTerms)
	v := p.r.d.state.vault
	p.b.clk.add(-400 * day)
	p.connect(t, "bob.brown", "bob.brown-pass")
	dn, login, upn := p.r.again(t, bobDN, nameLogin)
	key := p.r.keyOf(t, "ad", dn)
	if err := p.r.plainBind(t, upn, newcomerPass); err == nil || !v.names.held(key) {
		t.Fatalf("the new entry does not wait: %v", err)
	}
	p.r.remove(t, dn)
	p.r.syncCopy(t)
	p.pass(0)
	p.pass(85 * day) // the list shows the steps of the next seven days
	if !v.names.held(key) {
		t.Error("nobody waits before the term")
	}
	view, err := p.ctl.PlannedDeletion(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(view.Items, func(it privacy.Planned) bool { return it.ID == key && it.Account == login }) {
		t.Errorf("who waits is not in the planned deletion: %+v", view.Items)
	}
	p.pass(7 * day)
	if v.names.held(key) || len(p.r.recordAlerts()) != 0 {
		t.Errorf("who waits after the term: %+v", v.names.holds.List())
	}
	if names, ok := v.logins.Names(key); ok {
		t.Errorf("the names stay: %q", names)
	}
}

// TestStage38o_NamesDamaged: a record of names that cannot be read stops the
// check for nobody else, and a record of who waits leaves the others to decide
// about.
func TestStage38o_NamesDamaged(t *testing.T) {
	p := startNamed(t, "vault", "ad", false)
	v := p.r.d.state.vault
	former := p.r.keyOf(t, "ad", bobDN)
	p.blocked(t, "bob.brown", nil)
	for bucket, key := range map[string]string{store.BucketLogins: p.r.keyOf(t, "ad", graceDN), store.BucketNameHeld: p.r.keyOf(t, "ad", hankDN)} {
		if err := v.st.Put(bucket, key, []byte("{")); err != nil {
			t.Fatal(err)
		}
	}
	// What a restart does.
	v.logins = dirstate.NewLogins(v.st, vaultClock)
	v.loadLogins()
	v.names.load()
	dn, login, upn := p.r.again(t, bobDN, nameLogin, nameDN)
	key := p.r.keyOf(t, "ad", dn)
	p.r.dc.ResetCalls()
	if err := p.r.plainBind(t, upn, newcomerPass); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("an application without a copy: %v", err)
	}
	p.r.wentTo(t, false, "")
	p.r.syncCopy(t)
	if !v.names.held(key) || !v.names.held(p.r.keyOf(t, "ad", hankDN)) {
		t.Errorf("who waits: %+v", v.names.holds.List())
	}
	list, err := p.ctl.HeldNames()
	if err != nil || len(list) != 1 || list[0].Account != login {
		t.Fatalf("the list: %+v %v", list, err)
	}
	if told := p.r.recordAlerts(); len(told) != 1 || told[0].Object != "ad" || told[0].Accounts != 1 || told[0].Since.IsZero() {
		t.Errorf("the alerts: %+v", told)
	}
	p.decide(t, api.NameOther, key, former)
	if err := p.r.plainBind(t, upn, newcomerPass); err != nil {
		t.Errorf("after the decision: %v", err)
	}
}

// TestStage38o_NameOfTheEntry: the entry has a name of somebody who is gone
// since the copy was made. A link for 2FA answers like to a wrong password, and
// the password goes nowhere.
func TestStage38o_NameOfTheEntry(t *testing.T) {
	p := startAppLinks(t, "vault")
	link := p.appLink(t, "dan.davis")
	p.blocked(t, "bob.brown", nil)
	p.r.remove(t, bobDN)
	p.r.attr(t, danDN, "userPrincipalName", "bob.brown@test.aldap")
	p.r.dc.ResetCalls()
	status, body, secret, _ := p.linkStart(t, "dan.davis", link, "dan.davis-pass")
	if status != http.StatusForbidden || secret != nil {
		t.Errorf("the link: %d %s, a secret is given: %v", status, body, secret != nil)
	}
	p.r.wentTo(t, false, "")
}
