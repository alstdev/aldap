package vdir

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/upstream"
)

const (
	carolUp = "CN=Carol Clark,OU=Office,DC=test,DC=aldap"
	// allUsers selects person accounts, disabled ones included, so the
	// copy knows them as disabled (the default filter drops them).
	allUsers = "(&(objectCategory=person)(objectClass=user))"
)

// accessFixture is a vault-mode profile whose copy is synced from the
// test directory.
func accessFixture(t *testing.T, respectLockout bool, muts ...func(p *config.Profile)) *fixture {
	t.Helper()
	f := newFixture(t, func(p *config.Profile) {
		p.Filter = allUsers
		for _, m := range muts {
			m(p)
		}
	})
	// include_disabled keeps the disabled and expired accounts in the copy
	// with their state (SPEC §32.3); without it the copy leaves them out
	// (TestReplica_LeavesOutDisabled).
	f.d.o.Access = &AccessOptions{RespectLockout: respectLockout, IncludeDisabled: true}
	// The tests bind one account many times: the negative cache and the
	// account lockout (covered by their own tests) would answer first.
	f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
		c.NegativeCacheTTL = 0
		c.Account.MaxFailures = 100
		c.IP.MaxFailures = 1000
	})
	f.resync(t)
	return f
}

func (f *fixture) resync(t *testing.T) {
	t.Helper()
	data, n, err := f.d.SyncReplica(context.Background())
	if err != nil || n == 0 {
		t.Fatalf("sync: %v %d", err, n)
	}
	f.d.o.Replica = staticReplica{data: data}
}

// setAttr changes an attribute of a test directory entry.
func (f *fixture) setAttr(t *testing.T, dn, attr string, vals ...string) {
	t.Helper()
	e := f.dc.Dir.Lookup(dn)
	if e == nil {
		t.Fatalf("no entry %s", dn)
	}
	e = e.Clone()
	e.Set(attr, vals...)
	if err := f.dc.Dir.Upsert(e); err != nil {
		t.Fatal(err)
	}
}

// bindAs binds and returns the result, the bind_fail reason ("" on
// success) and whether the password reached the upstream.
func (f *fixture) bindAs(t *testing.T, name, pw string) (listener.Result, string, bool) {
	t.Helper()
	before := f.userBinds()
	f.ev.mu.Lock()
	n := len(f.ev.ev)
	f.ev.mu.Unlock()
	res := f.d.Bind(context.Background(), &listener.Conn{}, name, []byte(pw))
	reason := ""
	if res.Code != ldap.LDAPResultSuccess {
		f.ev.mu.Lock()
		for _, e := range f.ev.ev[n:] {
			if e.Event == events.BindFail {
				reason = e.Reason
			}
		}
		f.ev.mu.Unlock()
	}
	return res, reason, f.userBinds() != before
}

// TestAccess_Disabled covers TESTING 64: an account disabled in the
// directory is refused after the next sync (reason disabled) without
// asking the directory.
func TestAccess_Disabled(t *testing.T) {
	f := accessFixture(t, false)
	if res, reason, reached := f.bindAs(t, "carol.clark@test.aldap", "carol.clark-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
		t.Fatalf("disabled at sync: %v %q reached=%v", res, reason, reached)
	}
	if res, _, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
		t.Fatalf("enabled account: %v", res)
	}
	// Disabled in the directory: the copy decides only after a sync.
	f.setAttr(t, aliceUp, "userAccountControl", "514")
	if _, reason, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); reason != string(upstream.ReasonDisabled) || !reached {
		t.Fatalf("before a sync the directory decides: %q reached=%v", reason, reached)
	}
	f.resync(t)
	if res, reason, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonDisabled) || reached {
		t.Fatalf("disabled after sync: %v %q reached=%v", res, reason, reached)
	}
	// Every bind form resolves to the same account.
	for _, name := range []string{`TEST\alice.adams`, "alice.adams", "cn=alice.adams," + usersDN} {
		if _, reason, reached := f.bindAs(t, name, "alice.adams-pass"); reason != string(upstream.ReasonDisabled) || reached {
			t.Errorf("%s: %q reached=%v", name, reason, reached)
		}
	}
}

// TestAccess_ExpiresBetweenSyncs covers TESTING 65: the end of an account
// is checked on ALDAP's clock between syncs.
func TestAccess_ExpiresBetweenSyncs(t *testing.T) {
	f := newFixture(t, func(p *config.Profile) { p.Filter = allUsers })
	f.d.o.Access = &AccessOptions{}
	now := time.Now().UTC().Truncate(time.Second)
	f.d.now = func() time.Time { return now }
	end := now.Add(time.Hour)
	f.setAttr(t, aliceUp, "accountExpires", strconv.FormatInt(dirstate.ToFileTime(end), 10))
	f.resync(t)
	if res, _, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
		t.Fatalf("before the end: %v", res)
	}
	now = end.Add(time.Second)
	if res, reason, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonExpired) || reached {
		t.Fatalf("after the end: %v %q reached=%v", res, reason, reached)
	}
}

// TestAccess_Lockout covers TESTING 66: a directory lockout is not taken
// over by default (respect_lockout = false); with respect_lockout it
// refuses (locked_in_ad) without asking the directory.
func TestAccess_Lockout(t *testing.T) {
	for _, respect := range []bool{false, true} {
		t.Run(strconv.FormatBool(respect), func(t *testing.T) {
			f := newFixture(t, func(p *config.Profile) { p.Filter = allUsers })
			f.d.o.Access = &AccessOptions{RespectLockout: respect}
			f.setAttr(t, aliceUp, "lockoutTime", strconv.FormatInt(dirstate.ToFileTime(time.Now()), 10))
			f.resync(t)
			_, reason, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass")
			if respect {
				if reason != string(upstream.ReasonLockedInAD) || reached {
					t.Fatalf("respect_lockout: %q reached=%v", reason, reached)
				}
				return
			}
			// The copy lets the bind through; the directory answers it.
			if !reached {
				t.Fatalf("lockout taken over without respect_lockout: %q", reason)
			}
		})
	}
}

// TestAccess_OutsideCopy: an account the copy does not know is unknown
// (SPEC §17.2 "removed from the selection"); without a copy the directory
// decides; without Access (proxy mode) nothing changes.
func TestAccess_OutsideCopy(t *testing.T) {
	f := accessFixture(t, false)
	// Dropped from the copy: a sync that no longer selects alice.
	rd := f.d.o.Replica.(staticReplica).data.(*replicaData)
	trimmed := &replicaData{mem: rd.mem}
	for _, u := range rd.users {
		if !strings.EqualFold(u.up, aliceUp) {
			trimmed.users = append(trimmed.users, u)
		}
	}
	trimmed.index()
	f.d.o.Replica = staticReplica{data: trimmed}
	if res, reason, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) || reached {
		t.Fatalf("outside the copy: %v %q reached=%v", res, reason, reached)
	}
	// No copy yet: the state is unknown and blocks nobody.
	f.d.o.Replica = staticReplica{data: nil}
	if res, _, reached := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess || !reached {
		t.Fatalf("without a copy: %v", res)
	}
	// Proxy mode: the directory refuses carol itself, as before.
	f.resync(t)
	f.d.o.Access = nil
	if _, reason, reached := f.bindAs(t, "carol.clark@test.aldap", "carol.clark-pass"); !reached || reason != string(upstream.ReasonDisabled) {
		t.Fatalf("proxy mode: %q reached=%v", reason, reached)
	}
}

// TestReplica_ServiceFieldsHidden covers TESTING 70: the copy keeps the
// service fields, clients see only what the profile returns.
func TestReplica_ServiceFieldsHidden(t *testing.T) {
	f := accessFixture(t, true)
	rd := f.d.o.Replica.(staticReplica).data.(*replicaData)
	var carol *replicaUser
	for i := range rd.users {
		if strings.EqualFold(rd.users[i].up, carolUp) {
			carol = &rd.users[i]
		}
	}
	if carol == nil || !carol.acct.Disabled() || carol.acct.SAM != "carol.clark" || carol.acct.UPN != "carol.clark@test.aldap" || len(carol.acct.GUID) != 16 {
		t.Fatalf("service fields = %+v", carol)
	}
	for _, filter := range []string{"(objectClass=*)", "(userAccountControl=514)", "(accountExpires=*)", "(lockoutTime=*)"} {
		_, es := f.search(t, usersDN, listener.ScopeSub, filter)
		for _, e := range es {
			for _, a := range e.Attrs {
				switch strings.ToLower(a.Name) {
				case "useraccountcontrol", "accountexpires", "lockouttime":
					t.Fatalf("%s: %s returned %s", filter, e.DN, a.Name)
				}
			}
		}
		if filter != "(objectClass=*)" && len(es) != 0 {
			t.Fatalf("%s matched %d entries on a hidden attribute", filter, len(es))
		}
	}
	// A profile that returns userAccountControl shows it by its rules.
	g := newFixture(t, func(p *config.Profile) {
		p.Filter = allUsers
		p.Attrs.Allow = append(p.Attrs.Allow, "userAccountControl")
	})
	g.d.o.Access = &AccessOptions{IncludeDisabled: true}
	g.resync(t)
	_, es := g.search(t, "cn=carol.clark,"+usersDN, listener.ScopeBase, "(objectClass=*)", "userAccountControl", "accountExpires")
	if len(es) != 1 || len(es[0].Attrs) != 1 || es[0].Attrs[0].Values[0] != "514" {
		t.Fatalf("allowed attribute: %+v", es)
	}
}

// TestReplica_EncodeDecode: a copy read back from its encoding answers
// like the synced one (binary values and group members included); a copy
// of other groups is refused.
func TestReplica_EncodeDecode(t *testing.T) {
	f := accessFixture(t, false, func(p *config.Profile) {
		p.Groups = map[string]config.Group{
			"staff": {ObjectClass: "groupOfNames", Members: config.GroupMembers{ADGroups: []string{"CN=Staff,CN=Users,DC=test,DC=aldap"}}},
			"vip":   {ObjectClass: "groupOfNames", Members: config.GroupMembers{Include: []string{"alice.adams@test.aldap"}}},
		}
	})
	data := f.d.o.Replica.(staticReplica).data
	b, err := f.d.EncodeReplica(data)
	if err != nil {
		t.Fatal(err)
	}
	back, n, err := f.d.DecodeReplica(b)
	if err != nil || n != len(data.(*replicaData).users) {
		t.Fatalf("decode: %v %d", err, n)
	}
	search := func() string {
		t.Helper()
		var sb strings.Builder
		for _, base := range []string{usersDN, vb} {
			_, es := f.search(t, base, listener.ScopeSub, "(objectClass=*)")
			for _, e := range es {
				sb.WriteString(e.DN)
				for _, a := range e.Attrs {
					sb.WriteString("|" + a.Name + "=" + strings.Join(a.Values, ","))
				}
				sb.WriteString("\n")
			}
		}
		return sb.String()
	}
	want := search()
	f.d.o.Replica = staticReplica{data: back}
	if got := search(); got != want || !strings.Contains(got, "memberOf=") {
		t.Fatalf("decoded copy answers differently:\n%s\nwant\n%s", got, want)
	}
	if _, reason, _ := f.bindAs(t, "carol.clark@test.aldap", "carol.clark-pass"); reason != string(upstream.ReasonDisabled) {
		t.Fatalf("decoded copy lost the service fields: %q", reason)
	}
	if _, err := f.d.EncodeReplica("not a copy"); err == nil {
		t.Fatal("encoded foreign data")
	}
	if _, _, err := f.d.DecodeReplica([]byte("garbage")); err == nil {
		t.Fatal("decoded garbage")
	}
	other := newFixture(t, func(p *config.Profile) { p.Groups = nil })
	if _, _, err := other.d.DecodeReplica(b); err == nil {
		t.Fatal("decoded a copy of other groups")
	}
	if d := GuardDiff(data, back, time.Now(), false); d.Lost != 0 || d.Before != n {
		t.Fatalf("GuardDiff(same) = %+v", d)
	}
}
