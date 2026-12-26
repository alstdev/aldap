package vdir

import (
	"bytes"
	"encoding/gob"
	"slices"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/testdir"
	"aldap/internal/upstream"
)

// formerCopy is a copy as a version before 0.109.0 wrote it: the groups of
// a user stand under the text of the DN with its values not escaped, and
// each user has the groups found there.
func formerCopy(t *testing.T, d *Directory, data any, former map[string]string) []byte {
	t.Helper()
	b, err := d.EncodeReplica(data)
	if err != nil {
		t.Fatal(err)
	}
	var f replicaFile
	if err := gob.NewDecoder(bytes.NewReader(b)).Decode(&f); err != nil {
		t.Fatal(err)
	}
	f.Format = replicaFormatText
	groups := map[string][]string{}
	for key, g := range f.UserGroups {
		if text := former[key]; text != "" {
			key = text
		}
		groups[key] = append(groups[key], g...)
	}
	f.UserGroups = groups
	for i := range f.Users {
		key := dnKeyPrefix + canonicalDN(f.Users[i].Up)
		if text := former[key]; text != "" {
			key = text
		}
		e := &entry{attrs: f.Users[i].Attrs}
		e.set("memberOf", groups[key]...)
		f.Users[i].Attrs = e.attrs
	}
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(&f); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestStage38f_FormerCopy: a copy of the directory a version before 0.109.0
// kept is served, and a user gets from it neither the groups of another one
// nor fewer than the own ones.
func TestStage38f_FormerCopy(t *testing.T) {
	const (
		vera  = `CN=Vera Hill,OU=it,OU=Office,DC=test,DC=aldap`
		other = `CN=Vera Hill\,OU\=it,OU=Office,DC=test,DC=aldap`
		moss  = `CN=Moss\, Ida,OU=Office,DC=test,DC=aldap`
	)
	f := newFixture(t, func(p *config.Profile) {
		p.Groups = map[string]config.Group{"staff": {ObjectClass: "groupOfNames", Members: config.GroupMembers{Include: []string{"vera.hill@test.aldap", "ida.moss@test.aldap"}}}}
	})
	f.d.rules.Kind = "generic"
	ou := &testdir.Entry{DN: "OU=it,OU=Office,DC=test,DC=aldap"}
	ou.Add("objectClass", "top", "organizationalUnit")
	entries := append(make([]*testdir.Entry, 0, 4), ou)
	for dn, uid := range map[string]string{vera: "vera.hill", other: "other.one", moss: "ida.moss"} {
		e := &testdir.Entry{DN: dn}
		for _, a := range f.dc.Dir.Lookup(bobUp).Clone().Attrs {
			if l := strings.ToLower(a.Name); l != "distinguishedname" && l != "objectguid" && l != "memberof" {
				e.Add(a.Name, a.Values...)
			}
		}
		for attr, v := range map[string]string{"sAMAccountName": uid, "uid": uid, "userPrincipalName": uid + "@test.aldap", "mail": uid + "@test.aldap"} {
			e.Set(attr, v)
		}
		entries = append(entries, e)
	}
	for _, e := range entries {
		if err := f.dc.Dir.Upsert(e); err != nil {
			t.Fatal(err)
		}
	}
	data, _, err := f.d.SyncReplica(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	member := func(data any) map[string]bool {
		out := map[string]bool{}
		for _, u := range data.(*replicaData).users {
			if slices.ContainsFunc(u.full.get("memberOf"), func(s string) bool { return strings.HasPrefix(strings.ToLower(s), "cn=staff,") }) {
				out[u.up] = true
			}
		}
		return out
	}
	want := map[string]bool{vera: true, moss: true}
	if got := member(data); len(got) != 2 || !got[vera] || !got[moss] {
		t.Fatalf("the copy of now: %v", got)
	}
	former := map[string]string{}
	for _, dn := range []string{other, moss} {
		former[dnKeyPrefix+canonicalDN(dn)] = dnKeyPrefix + strings.ToLower(strings.ReplaceAll(dn, `\`, ""))
	}
	raw := formerCopy(t, f.d, data, former)
	back, n, err := f.d.DecodeReplica(raw)
	if err != nil || n != len(data.(*replicaData).users) {
		t.Fatalf("the copy of a former version: %d, %v", n, err)
	}
	got := member(back)
	for _, dn := range []string{vera, other, moss, bobUp} {
		if got[dn] != want[dn] {
			t.Errorf("%s: a member of the group: %v, want %v", dn, got[dn], want[dn])
		}
	}
	rd := back.(*replicaData)
	if g := rd.mem.userGroups[dnKeyPrefix+canonicalDN(moss)]; len(g) != 1 {
		t.Errorf("groups of ida.moss: %v", g)
	}
	if g := rd.mem.userGroups[dnKeyPrefix+canonicalDN(other)]; len(g) != 0 {
		t.Errorf("groups of other.one: %v", g)
	}
	if !ReplicaRespelled(back) || ReplicaRespelled(nil) {
		t.Error("the copy does not tell the names a former version wrote in another form")
	}
}

// TestStage38f_WaitForTheKeys: while the records of the directory wait for
// their keys, every bind that needs them answers the same, whether the name
// of the account is one that had another key or not.
func TestStage38f_WaitForTheKeys(t *testing.T) {
	f, _ := localFixture(t)
	f.d.rules.Kind = "generic"
	waits := true
	f.d.o.Keys = func() dirstate.KeyScheme { return dirstate.KeyScheme{OldText: true} }
	f.d.o.Waits = func() bool { return waits }
	for _, name := range []string{"alice.adams@test.aldap", "nobody@test.aldap"} {
		if res, reason, _ := f.bindAs(t, name, "alice.adams-pass"); res.Code != ldap.LDAPResultUnavailable || reason != string(upstream.ReasonKeysMoving) {
			t.Errorf("%s while the records wait: %v %q", name, res, reason)
		}
	}
	waits = false
	if _, reason, _ := f.bindAs(t, "alice.adams@test.aldap", "alice.adams-pass"); reason == string(upstream.ReasonKeysMoving) {
		t.Error("the accounts wait after the move")
	}
}

// TestStage38f_InactivityUnderFormerKey: a lock for inactivity a former
// version kept under its text of the DN refuses the account, and nobody
// else.
func TestStage38f_InactivityUnderFormerKey(t *testing.T) {
	const dn = `CN=Moss\, Ida,OU=Office,DC=test,DC=aldap`
	f := accessFixture(t, false)
	f.d.rules.Kind = "generic"
	in := newFakeInactive()
	in.lock(dirstate.FormerDNKey(dn), "")
	f.d.o.Inactive = in
	if r := f.d.inactiveRefusal(&dirstate.Account{DN: dn}); r != upstream.ReasonAccountInactive {
		t.Errorf("the locked account: %q", r)
	}
	if r := f.d.inactiveRefusal(&dirstate.Account{DN: bobUp}); r != "" {
		t.Errorf("another account: %q", r)
	}
}

// TestStage38f_InactivityOfMovedEntry: a lock for inactivity refuses an
// account by a key noted for its entry and by the one the last copy had.
// While the store is locked and nobody can tell the former key of an account,
// it is refused as long as such a lock is there, and nobody else is.
func TestStage38f_InactivityOfMovedEntry(t *testing.T) {
	f, _ := localFixture(t)
	f.d.rules.Kind = "generic"
	in := newFakeInactive()
	in.lock("noted", "")
	in.lock("last", "")
	f.d.o.Inactive = in
	entry := dirstate.EntryID("u")
	f.d.o.Noted = func(a *dirstate.Account) []string {
		if a.Entry == entry {
			return []string{"noted"}
		}
		return nil
	}
	for name, tt := range map[string]struct {
		a    dirstate.Account
		want upstream.Reason
	}{
		"noted":     {dirstate.Account{DN: bobUp, Entry: entry}, upstream.ReasonAccountInactive},
		"last copy": {dirstate.Account{DN: bobUp, ID: "b", FormerUnknown: true, LastKey: "last"}, upstream.ReasonAccountInactive},
		"another":   {dirstate.Account{DN: bobUp, Entry: dirstate.EntryID("v")}, ""},
	} {
		if r := f.d.inactiveRefusal(&tt.a); r != tt.want {
			t.Errorf("%s: %q, want %q", name, r, tt.want)
		}
	}
	for name, tt := range map[string]struct {
		a      dirstate.Account
		unread bool
		want   upstream.Reason
	}{
		"unknown, store locked": {dirstate.Account{DN: bobUp, ID: "b", FormerUnknown: true}, true, upstream.ReasonStoreLocked},
		"unknown, store open":   {dirstate.Account{DN: bobUp, ID: "b", FormerUnknown: true}, false, ""},
		"known, store locked":   {dirstate.Account{DN: bobUp, ID: "b", PrevKey: "p"}, true, ""},
	} {
		in.unread = tt.unread
		b := &bindCtx{resolved: true, acct: tt.a}
		if res := f.d.inactiveCheck(b); (res != nil) != (tt.want != "") || b.reason != tt.want {
			t.Errorf("%s: refused %v, %q, want %q", name, res != nil, b.reason, tt.want)
		}
	}
}

// TestStage38f_CopyKeepsKeys: a copy tells the scheme it was read with, finds
// an account by what names its entry, and keeps the key of an account whose
// entry has no value of id_attribute any more, however often it is read
// again.
func TestStage38f_CopyKeepsKeys(t *testing.T) {
	f, _ := localFixture(t)
	scheme := dirstate.KeyScheme{Attr: "employeeNumber", Entries: true}
	f.genericKeys(t, &scheme)
	f.setAttr(t, bobUp, "employeeNumber", "E-1")
	f.setAttr(t, bobUp, "entryUUID", "u-1")
	var data any
	sync := func() dirstate.Account {
		t.Helper()
		f.resync(t)
		var ok bool
		if data, _, ok = f.d.o.Replica.Current(); !ok {
			t.Fatal("no copy")
		}
		a, ok := ReplicaAccountOfEntry(data, dirstate.EntryID("u-1"))
		if !ok || a.DN != bobUp {
			t.Fatalf("by the entry: %+v, %v", a, ok)
		}
		return a
	}
	if a := sync(); a.Key() != dirstate.IDKey("E-1") || a.LastKey != "" {
		t.Errorf("with a value: %+v", a)
	}
	f.setAttr(t, bobUp, "employeeNumber")
	for range 2 {
		if a := sync(); !a.NoID || a.LastKey != dirstate.IDKey("E-1") {
			t.Errorf("without a value: %+v", a)
		}
	}
	raw, err := f.d.EncodeReplica(data)
	if err != nil {
		t.Fatal(err)
	}
	accts, keys, err := LastAccounts(raw)
	if err != nil || keys != scheme || len(accts) != len(data.(*replicaData).users) {
		t.Errorf("read back: %d accounts, %+v, %v", len(accts), keys, err)
	}
	if !slices.ContainsFunc(accts, func(a dirstate.Account) bool { return a.DN == bobUp && a.LastKey == dirstate.IDKey("E-1") }) {
		t.Error("the copy on disk lost the key")
	}
	if _, _, err := LastAccounts([]byte("x")); err == nil {
		t.Error("a damaged copy was read")
	}
	if _, ok := ReplicaAccountOfEntry(data, dirstate.EntryID("nobody")); ok {
		t.Error("an entry nobody has was found")
	}
	if _, ok := ReplicaAccountOfEntry(nil, dirstate.EntryID("u-1")); ok {
		t.Error("found without a copy")
	}
}
