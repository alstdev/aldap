package vdir

import (
	"context"
	"encoding/hex"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// TestStage38f_DNNamesOnePerson: a read under the DN of one of several
// people of one name gives that person alone, live and from the copy,
// whatever the client's limit and filter are; the name alone and a wrong
// identifier name nobody.
func TestStage38f_DNNamesOnePerson(t *testing.T) {
	same := func(p *config.Profile) {
		p.RDNAttr = "department"
		p.Attrs.Allow = append(p.Attrs.Allow, "department")
	}
	live := newFixture(t, same)
	copied, rep := replicaFixture(t, same)
	if err := rep.Sync(context.Background(), copied.d.SyncReplica); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]*fixture{"live": live, "copy": copied} {
		read := func(base string, scope listener.Scope, filter string, limit int) (uint16, []listener.Entry) {
			res, es := f.searchReq(t, &listener.SearchRequest{Base: base, Scope: scope, Filter: filter, SizeLimit: limit, Attrs: []string{"sAMAccountName", "department"}})
			return uint16(res.Code), es
		}
		_, people := f.search(t, usersDN, listener.ScopeOne, "(department=IT)", "sAMAccountName")
		if len(people) < 2 {
			t.Fatalf("%s: people of one name: %v", name, dns(people))
		}
		for _, p := range people {
			login := attr(p, "sAMAccountName")[0]
			for _, scope := range []listener.Scope{listener.ScopeBase, listener.ScopeSub} {
				for _, filter := range []string{"(objectClass=*)", "(&(objectClass=user)(sAMAccountName=" + login + "))"} {
					for _, limit := range []int{0, 1} {
						if code, es := read(p.DN, scope, filter, limit); code != ldap.LDAPResultSuccess || len(es) != 1 || es[0].DN != p.DN || attr(es[0], "sAMAccountName")[0] != login {
							t.Errorf("%s: %s, scope %v, filter %s, limit %d: code %d, %v", name, p.DN, scope, filter, limit, code, dns(es))
						}
					}
				}
			}
			if code, es := read(p.DN, listener.ScopeBase, "(!(sAMAccountName="+login+"))", 0); code != ldap.LDAPResultSuccess || len(es) != 0 {
				t.Errorf("%s: a filter that does not match %s: code %d, %v", name, login, code, dns(es))
			}
			if code, es := read(strings.ToUpper(p.DN), listener.ScopeBase, "(objectClass=*)", 0); code != ldap.LDAPResultSuccess || len(es) != 1 || attr(es[0], "sAMAccountName")[0] != login {
				t.Errorf("%s: in capitals: code %d, %v", name, code, dns(es))
			}
		}
		for _, base := range []string{"cn=IT," + usersDN, "cn=IT+objectGUID=" + hex.EncodeToString([]byte("nobody")) + "," + usersDN, "cn=IT+objectGUID=zz," + usersDN, "cn=IT+sn=Adams," + usersDN} {
			if code, es := read(base, listener.ScopeBase, "(objectClass=*)", 0); code != ldap.LDAPResultNoSuchObject || len(es) != 0 {
				t.Errorf("%s: %s: code %d, %v", name, base, code, dns(es))
			}
		}
	}
}

// TestStage38f_DNOutlivesTheNamesake: the DN a person had while others had
// the name too stays theirs, for reads and for binds, and a wrong identifier
// is nobody's.
func TestStage38f_DNOutlivesTheNamesake(t *testing.T) {
	const alice, bob = "CN=Alice Adams,OU=Office,DC=test,DC=aldap", "CN=Bob Brown,OU=Office,DC=test,DC=aldap"
	live := newFixture(t, nil)
	local, passwords := localFixture(t)
	passwords.pw[local.key(t, "alice.adams")] = alicePW
	for name, f := range map[string]*fixture{"live": live, "copy": local} {
		dn := func(up string) string {
			return f.d.rules.LeafDN(profile.Leaf{Name: "alice.adams", ID: leafID(f.dc.Dir.Lookup(up).First(attrObjectGUID), up)})
		}
		hers, wrong := dn(alice), dn(bob)
		if res, es := f.search(t, hers, listener.ScopeBase, "(objectClass=*)", "sAMAccountName"); res.Code != ldap.LDAPResultSuccess || len(es) != 1 || es[0].DN != hers {
			t.Errorf("%s: a read of %s: code %d, %v", name, hers, res.Code, dns(es))
		}
		if res, es := f.search(t, wrong, listener.ScopeBase, "(objectClass=*)", "sAMAccountName"); res.Code != ldap.LDAPResultNoSuchObject || len(es) != 0 {
			t.Errorf("%s: a read of %s: code %d, %v", name, wrong, res.Code, dns(es))
		}
		if res, reason, _ := f.bindAs(t, hers, alicePW); res.Code != ldap.LDAPResultSuccess {
			t.Errorf("%s: a bind as %s: code %d, %s", name, hers, res.Code, reason)
		}
		if res, reason, sent := f.bindAs(t, wrong, alicePW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) || sent {
			t.Errorf("%s: a bind as %s: code %d, %s", name, wrong, res.Code, reason)
		}
	}
}

// TestStage38f_BindAmongNamesakes: people of one name sign in with the DN of
// each, and the name alone signs in nobody.
func TestStage38f_BindAmongNamesakes(t *testing.T) {
	f := newFixture(t, func(p *config.Profile) { p.RDNAttr = "displayName" })
	names := []string{"CN=Alice Adams,OU=Office,DC=test,DC=aldap", "CN=Bob Brown,OU=Office,DC=test,DC=aldap", "CN=Dan Davis,OU=Office,DC=test,DC=aldap"}
	for _, who := range names {
		f.setAttr(t, who, "displayName", "Sam Smith")
	}
	_, es := f.search(t, usersDN, listener.ScopeOne, "(displayName=Sam Smith)", "sAMAccountName")
	if len(es) != 3 {
		t.Fatalf("%v", dns(es))
	}
	for _, e := range es {
		want := ldap.LDAPResultInvalidCredentials
		if attr(e, "sAMAccountName")[0] == "alice.adams" {
			want = ldap.LDAPResultSuccess
		}
		if res, reason, sent := f.bindAs(t, e.DN, alicePW); res.Code != want || !sent {
			t.Errorf("a bind as %s: code %d, %s", e.DN, res.Code, reason)
		}
	}
	if res, reason, sent := f.bindAs(t, "cn=Sam Smith,"+usersDN, alicePW); res.Code != ldap.LDAPResultInvalidCredentials || reason != string(upstream.ReasonUnknownAccount) || sent {
		t.Errorf("a bind with the name alone: code %d, %s", res.Code, reason)
	}
}

// TestStage38f_NamesInAnEvent: the event of a search keeps a bounded part of
// the names it asked for.
func TestStage38f_NamesInAnEvent(t *testing.T) {
	d, _, ev := fakeDir(t, 3, nil, Options{})
	d.Search(context.Background(), boundConn("192.0.2.9"), &listener.SearchRequest{Base: usersDN, Scope: listener.ScopeSub, Filter: "(uid=x)", Attrs: []string{"cn", strings.Repeat("щ", 125)}}, &collector{})
	e := ev.last(events.Search)
	if e == nil {
		t.Fatal("no event")
	}
	if names, ok := e.Data["attrs_requested"].([]string); !ok || len(names) != 2 || names[0] != "cn" || len(names[1]) > maxEventName || !utf8.ValidString(names[1]) {
		t.Errorf("names: %q", e.Data["attrs_requested"])
	}
}
