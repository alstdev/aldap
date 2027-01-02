package vdir

import (
	"bytes"
	"context"
	"encoding/gob"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/identity"
	"aldap/internal/listener"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// kinds are the kinds of a directory with the attribute of the record key.
var kinds = map[string]string{"ad": identity.AttrGUID, "generic": identity.AttrUUID}

// ownKey is the record key of an entry of the directory in the kind of the
// fixture.
func (f *fixture) ownKey(t *testing.T, dn string) string {
	t.Helper()
	e := f.dc.Dir.Lookup(dn)
	if e == nil {
		t.Fatalf("no entry %s", dn)
	}
	a := dirstate.Account{DN: dn}
	a.Identify(identity.Of(f.d.rules.Kind), func(attr string) []string { return e.Get(attr) })
	return a.OwnKey()
}

// keyed makes the directory of the fixture one of the kind, with the names
// such a directory gives alice.adams and bob.brown.
func (f *fixture) keyed(t *testing.T, kind string) {
	t.Helper()
	f.d.rules.Kind = kind
	for dn, name := range map[string]string{aliceUp: "alice.adams", bobUp: "bob.brown"} {
		f.setAttr(t, dn, "uid", name)
		f.setAttr(t, dn, "mail", name+"@test.aldap")
	}
}

// without is an application without a copy of a directory of the kind.
func without(t *testing.T, kind string, muts ...func(p *config.Profile)) *fixture {
	t.Helper()
	f := newFixture(t, func(p *config.Profile) {
		withAppGroup(p)
		for _, m := range muts {
			m(p)
		}
	})
	f.d.o.Access = &AccessOptions{}
	f.keyed(t, kind)
	return f
}

// keyNames are the forms of the name of alice.adams.
var keyNames = []string{"alice.adams", `TEST\alice.adams`, "alice.adams@test.aldap", "cn=alice.adams," + usersDN}

// people lists the names of the users and of the members of the groups an
// application finds; the entryUUID the core asks for must not be among the
// answers.
func (f *fixture) people(t *testing.T) (users, members []string) {
	t.Helper()
	res, es := f.search(t, vb, listener.ScopeSub, "(objectClass=*)", "*")
	if res.Code != ldap.LDAPResultSuccess {
		t.Fatal(res)
	}
	for _, e := range es {
		dn := strings.ToLower(e.DN)
		if rest, ok := strings.CutSuffix(dn, ","+strings.ToLower(usersDN)); ok {
			users = append(users, strings.TrimPrefix(rest, "cn="))
		}
		for _, a := range e.Attrs {
			if strings.EqualFold(a.Name, identity.AttrUUID) {
				t.Errorf("%s: the attribute of the record key reached the application", e.DN)
			}
			if !strings.EqualFold(a.Name, "member") {
				continue
			}
			for _, v := range a.Values {
				name, _, _ := strings.Cut(strings.ToLower(v), ",")
				members = append(members, strings.TrimPrefix(name, "cn="))
			}
		}
	}
	return users, members
}

// TestStage38o_BlockWithoutCopy: an application without a copy of the
// directory finds a block by the identifier the directory returns with the
// account: at a bind by every form of the name, in a search and among the
// members of a group.
func TestStage38o_BlockWithoutCopy(t *testing.T) {
	for kind := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := without(t, kind)
			b := newFakeBlocks()
			b.keys[f.ownKey(t, aliceUp)] = true
			f.d.o.Blocks = b
			for _, name := range keyNames {
				if _, reason, reached := f.bindAs(t, name, "alice.adams-pass"); reason != string(upstream.ReasonBlockedLocal) || reached {
					t.Errorf("%s: reason %q, password sent %v", name, reason, reached)
				}
			}
			if res, reason, _ := f.bindAs(t, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
				t.Errorf("another account: %v %q", res, reason)
			}
			users, members := f.people(t)
			if slices.Contains(users, "alice.adams") || slices.Contains(members, "alice.adams") || !slices.Contains(users, "bob.brown") || !slices.Contains(members, "bob.brown") {
				t.Errorf("users %v, members %v", users, members)
			}
		})
	}
}

// TestStage38o_InactiveWithoutCopy: an account locked for inactivity is
// refused by every form of its name in an application without a copy, also
// with no ALDAP block in the store; a bind is marked under the key.
func TestStage38o_InactiveWithoutCopy(t *testing.T) {
	f := without(t, "generic")
	b, in := newFakeBlocks(), newFakeInactive()
	b.any = false
	f.d.o.Blocks, f.d.o.Inactive = b, in
	in.lock(f.ownKey(t, aliceUp), "")
	for _, name := range keyNames {
		if _, blocked, _, reached := inactiveBind(t, f, name, "alice.adams-pass"); blocked != string(upstream.ReasonAccountInactive) || reached {
			t.Errorf("%s: blocked %q, password sent %v", name, blocked, reached)
		}
	}
	if res, _, _, _ := inactiveBind(t, f, "bob.brown@test.aldap", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("another account: %v", res)
	}
	if _, bound := in.take(); !slices.Equal(bound, []string{f.ownKey(t, bobUp) + "/" + f.d.rules.Name}) {
		t.Errorf("binds marked: %v", bound)
	}
}

// TestStage38o_NoID is TESTING.md 669: a person whose entry has no right
// identifier does not exist for the applications. Every form of the name is
// refused like one nobody has, no password goes to the directory, no search
// and no group tells the person, and the event has the reason no_id. With
// the identifier back everything works again.
func TestStage38o_NoID(t *testing.T) {
	bad := map[string][][]string{
		"ad":      {nil, {"short"}, {"0123456789abcdef", "fedcba9876543210"}},
		"generic": {nil, {"E-1"}, {testdir.UUID("a"), testdir.UUID("b")}},
	}
	for kind, attr := range kinds {
		for name, copied := range map[string]bool{"copy": true, "no_copy": false} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				f := without(t, kind)
				f.d.o.Guard = testGuard(t, f.ev, func(c *config.Ratelimit) {
					c.NegativeCacheTTL = 0
					c.Account.MaxFailures, c.AccountTotal.MaxFailures, c.IP.MaxFailures = 1000, 1000, 1000
				})
				read := func() {
					f.d.InvalidateMembership()
					if copied {
						f.resync(t)
					}
				}
				right := f.dc.Dir.Lookup(aliceUp).Get(attr)
				for _, vals := range bad[kind] {
					f.setAttr(t, aliceUp, attr, vals...)
					read()
					unknown, _, _ := f.bindAs(t, "nobody.here", "alice.adams-pass")
					for _, form := range keyNames {
						res, reason, reached := f.bindAs(t, form, "alice.adams-pass")
						if res.Code != unknown.Code || res.Diagnostic != unknown.Diagnostic || reason != string(upstream.ReasonNoID) || reached {
							t.Errorf("%q, %s: %v %q, password sent %v", vals, form, res, reason, reached)
						}
					}
					users, members := f.people(t)
					if slices.Contains(users, "alice.adams") || slices.Contains(members, "alice.adams") || !slices.Contains(users, "bob.brown") || !slices.Contains(members, "bob.brown") {
						t.Errorf("%q: users %v, members %v", vals, users, members)
					}
				}
				f.setAttr(t, aliceUp, attr, right...)
				read()
				if res, reason, _ := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
					t.Errorf("with the identifier again: %v %q", res, reason)
				}
				if users, members := f.people(t); !slices.Contains(users, "alice.adams") || !slices.Contains(members, "alice.adams") {
					t.Errorf("with the identifier again: users %v, members %v", users, members)
				}
			})
		}
	}
}

// TestStage38o_NoIDLocal: with own passwords a person without a right
// identifier gets the answer of a name nobody has, after the same hash
// computations, and the event tells why; a block tells its own reason.
func TestStage38o_NoIDLocal(t *testing.T) {
	f, fl := localFixture(t)
	f.keyed(t, "generic")
	f.resync(t)
	fl.pw[f.key(t, "alice.adams")] = ownPW
	if res, reason, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
		t.Fatalf("with an identifier: %v %q", res, reason)
	}
	n, rd := 0, f.d.o.Replica
	if data, _, _ := rd.Current(); data != nil {
		n = data.(*replicaData).known()
	}
	f.setAttr(t, aliceUp, identity.AttrUUID)
	data, known, err := f.d.SyncReplica(context.Background())
	if err != nil || known != n-1 {
		t.Fatalf("the copy knows %d accounts of %d, %v", known, n, err)
	}
	f.d.o.Replica = staticReplica{data: data}
	ask := func(name string) (listener.Result, string, int) {
		fl.hashes()
		res, reason, _ := f.bindAs(t, name, ownPW)
		checks, dummies := fl.hashes()
		return res, reason, checks + dummies
	}
	unknown, _, hashes := ask("nobody.here")
	for _, form := range keyNames {
		if res, reason, h := ask(form); res.Code != unknown.Code || res.Diagnostic != unknown.Diagnostic || reason != string(upstream.ReasonNoID) || h != hashes || h == 0 {
			t.Errorf("%s: %v %q after %d hashes, an unknown name after %d", form, res, reason, h, hashes)
		}
	}
	f.d.o.Blocks = newFakeBlocks(aliceUp)
	if _, reason, _ := ask("alice.adams"); reason != string(upstream.ReasonBlockedLocal) {
		t.Errorf("blocked: %q", reason)
	}
}

// TestStage38o_NewEntryOfTheName: the DN and the login given to another
// entry bring it neither the password nor the 2FA of the former person.
func TestStage38o_NewEntryOfTheName(t *testing.T) {
	for kind, attr := range kinds {
		t.Run(kind, func(t *testing.T) {
			f, fl := localFixture(t)
			f.keyed(t, kind)
			f.resync(t)
			fl.pw[f.key(t, "alice.adams")] = ownPW
			if res, reason, _ := f.bindAs(t, "alice.adams", ownPW); res.Code != ldap.LDAPResultSuccess {
				t.Fatalf("the person: %v %q", res, reason)
			}
			other := map[string]string{"ad": "another-entry-16", "generic": testdir.UUID("another")}[kind]
			f.setAttr(t, aliceUp, attr, other)
			f.resync(t)
			if _, reason, _ := f.bindAs(t, "alice.adams", ownPW); reason != string(upstream.ReasonNoLocalPassword) {
				t.Errorf("another entry with the name: %q", reason)
			}
		})
	}
}

// TestStage38o_RepeatedKey: an identifier that two entries of the directory
// have gives neither of them access (TESTING.md 670), whatever the order of
// the answers; an entry that was only moved while the copy was read keeps it.
func TestStage38o_RepeatedKey(t *testing.T) {
	for kind, attr := range kinds {
		t.Run(kind, func(t *testing.T) {
			f := accessFixture(t, false)
			f.keyed(t, kind)
			f.resync(t)
			id := f.dc.Dir.Lookup(aliceUp).Get(attr)
			own := f.dc.Dir.Lookup(bobUp).Get(attr)
			f.setAttr(t, bobUp, attr, id...)
			f.resync(t)
			for _, name := range []string{"alice.adams", "bob.brown"} {
				if _, reason, reached := f.bindAs(t, name, name+"-pass"); reason != string(upstream.ReasonNoID) || reached {
					t.Errorf("%s: %q, password sent %v", name, reason, reached)
				}
			}
			data, _, _ := f.d.o.Replica.Current()
			key := f.ownKey(t, aliceUp)
			if !ReplicaRepeated(data, key) || len(ReplicaShared(data)) != 2 {
				t.Errorf("repeated %v, shared %+v", ReplicaRepeated(data, key), ReplicaShared(data))
			}
			if same, changed := ShareKeys(data, func(string) bool { return false }); changed || same != data {
				t.Error("the marks of the directory itself were taken away")
			}
			raw, err := f.d.EncodeReplica(data)
			if err != nil {
				t.Fatal(err)
			}
			if back, _, err := f.d.DecodeReplica(raw); err != nil || !ReplicaRepeated(back, key) || len(ReplicaShared(back)) != 2 {
				t.Errorf("from disk: %v", err)
			}
			f.setAttr(t, bobUp, attr, own...)
			f.resync(t)
			for _, name := range []string{"alice.adams", "bob.brown"} {
				if res, reason, _ := f.bindAs(t, name, name+"-pass"); res.Code != ldap.LDAPResultSuccess {
					t.Errorf("%s with an own identifier again: %v %q", name, res, reason)
				}
			}
		})
	}
}

// movedMeanwhile answers the people of the directory as they were before one
// entry got another DN, together with the entry under the new one.
type movedMeanwhile struct {
	Searcher
	before upstream.Entry
}

func (m movedMeanwhile) Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	r, err := m.Searcher.Search(ctx, req)
	if err != nil || req.Scope == upstream.ScopeBase || !slices.Contains(req.Attrs, dirstate.AttrUserAccountControl) {
		return r, err
	}
	c := *r
	c.Entries = append([]upstream.Entry{m.before}, r.Entries...)
	return &c, nil
}

// TestStage38o_MovedWhileRead: an entry met under its former and its new DN
// while the copy was read is one person.
func TestStage38o_MovedWhileRead(t *testing.T) {
	f := accessFixture(t, false)
	r, err := f.d.up.Search(context.Background(), upstream.SearchRequest{Base: bobUp, Scope: upstream.ScopeBase, Filter: f.d.rules.Filter,
		Attrs: append(f.d.serviceAttrList(), f.d.rules.RDNAttr)})
	if err != nil || len(r.Entries) != 1 {
		t.Fatal(err, r)
	}
	before := r.Entries[0]
	before.DN = "CN=Bob Before," + strings.SplitN(bobUp, ",", 2)[1]
	f.d.up = movedMeanwhile{Searcher: f.d.up, before: before}
	f.resync(t)
	data, _, _ := f.d.o.Replica.Current()
	if a, ok := ReplicaAccount(data, f.ownKey(t, bobUp)); !ok || a.DN != bobUp {
		t.Errorf("the person: %+v %v", a, ok)
	}
	for _, a := range ReplicaAccounts(data) {
		if a.DN == before.DN {
			t.Error("the former place of the entry is in the copy")
		}
	}
	// The copy of another application has the entry under a third DN, where
	// it is not any more.
	f.d.o.Elsewhere = func(string) []string { return []string{"CN=Bob Third,DC=test,DC=aldap"} }
	f.resync(t)
	if data, _, _ = f.d.o.Replica.Current(); len(ReplicaShared(data)) != 0 {
		t.Errorf("shared with a former place: %+v", ReplicaShared(data))
	}
	// Under a DN where another entry does have it, both are closed.
	other := &testdir.Entry{DN: "CN=Other,DC=test,DC=aldap"}
	other.Add("objectClass", "contact")
	other.Add(identity.AttrGUID, f.dc.Dir.Lookup(bobUp).First(identity.AttrGUID))
	if err := f.dc.Dir.Upsert(other); err != nil {
		t.Fatal(err)
	}
	f.d.o.Elsewhere = func(string) []string { return []string{other.DN} }
	f.resync(t)
	if data, _, _ = f.d.o.Replica.Current(); len(ReplicaShared(data)) == 0 {
		t.Error("an identifier of two entries counts as one of a person")
	}
}

// TestStage38o_RepeatedLive: an application without a copy refuses a person
// whose key Options.Repeated names.
func TestStage38o_RepeatedLive(t *testing.T) {
	f := without(t, "ad")
	key := f.ownKey(t, aliceUp)
	f.d.o.Repeated = func(a *dirstate.Account) bool { return a.Key() == key }
	if _, reason, reached := f.bindAs(t, "alice.adams", "alice.adams-pass"); reason != string(upstream.ReasonNoID) || reached {
		t.Errorf("alice.adams: %q, password sent %v", reason, reached)
	}
	if res, reason, _ := f.bindAs(t, "bob.brown", "bob.brown-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("bob.brown: %v %q", res, reason)
	}
}

// TestStage38o_NoStore: without the store nothing asks for an identifier:
// the requests to the directory and the answers stay what they were.
func TestStage38o_NoStore(t *testing.T) {
	f := newFixture(t, nil)
	f.keyed(t, "generic")
	f.setAttr(t, aliceUp, identity.AttrUUID)
	if f.d.keys() != identity.None || f.d.keyAttrs() != nil {
		t.Fatal("an identifier is asked for")
	}
	if res, reason, _ := f.bindAs(t, "alice.adams", "alice.adams-pass"); res.Code != ldap.LDAPResultSuccess {
		t.Errorf("without an identifier and without the store: %v %q", res, reason)
	}
	if users, _ := f.people(t); !slices.Contains(users, "alice.adams") {
		t.Errorf("users %v", users)
	}
}

// TestStage38o_FormerCopy: a copy another version wrote is not served; its
// accounts are read for the last list of people.
func TestStage38o_FormerCopy(t *testing.T) {
	f := accessFixture(t, false)
	data, _, _ := f.d.o.Replica.Current()
	raw, err := f.d.EncodeReplica(data)
	if err != nil {
		t.Fatal(err)
	}
	if accts, err := LastAccounts(raw); err != nil || len(accts) != len(data.(*replicaData).users) {
		t.Errorf("read back: %d accounts, %v", len(accts), err)
	}
	old := recode(t, raw, func(f *replicaFile) { f.Format = replicaFormat - 1 })
	if _, _, err := f.d.DecodeReplica(old); err == nil {
		t.Error("a copy of a former version is served")
	}
	if accts, err := LastAccounts(old); err != nil || len(accts) == 0 {
		t.Errorf("the accounts of a former copy: %d, %v", len(accts), err)
	}
	if _, err := LastAccounts([]byte("x")); err == nil {
		t.Error("a damaged copy was read")
	}
}

// recode changes an encoded copy.
func recode(t *testing.T, raw []byte, change func(f *replicaFile)) []byte {
	t.Helper()
	var f replicaFile
	if err := gob.NewDecoder(bytes.NewReader(raw)).Decode(&f); err != nil {
		t.Fatal(err)
	}
	change(&f)
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
