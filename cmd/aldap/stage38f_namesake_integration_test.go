//go:build integration

package main

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestStage38f_MemberOfAGroupIsThatPerson: an application takes the DN of a
// member from a group and reads the person by it. Of two people with one
// display name it gets the member, live and from the copy.
func TestStage38f_MemberOfAGroupIsThatPerson(t *testing.T) {
	for _, mode := range []string{"none", "replica"} {
		t.Run(mode, func(t *testing.T) {
			t.Setenv("ALDAP_PROFILE_APP_RDN_ATTR", "displayName")
			r := startDaemonApp(t, "\n[profile.app.groups.one]\nmembers.include = [\"alice.adams\"]\n[profile.app.groups.two]\nmembers.include = [\"bob.brown\"]\n", "cache.mode = \""+mode+"\"\n")
			r.setDirAttr(t, aliceDN, "displayName", "Sam Smith")
			r.setDirAttr(t, bobDN, "displayName", "Sam Smith")
			if mode == "replica" {
				r.syncCopy(t)
			}
			c := r.ldaps(t)
			if err := c.Bind(tClientDN, clientPassword); err != nil {
				t.Fatal(err)
			}
			read := func(base, attr string) []*ldap.Entry {
				t.Helper()
				res, err := c.Search(ldap.NewSearchRequest(base, ldap.ScopeBaseObject, 0, 1, 0, false, "(objectClass=*)", []string{attr}, nil))
				if err != nil {
					t.Fatalf("%s: %v", base, err)
				}
				return res.Entries
			}
			for group, want := range map[string]string{"one": "alice.adams", "two": "bob.brown"} {
				members := read("cn="+group+",ou=groups,ou=app,dc=aldap", "member")[0].GetAttributeValues("member")
				if len(members) != 1 {
					t.Fatalf("group %s: members %v", group, members)
				}
				if people := read(members[0], "sAMAccountName"); len(people) != 1 || people[0].DN != members[0] || people[0].GetAttributeValue("sAMAccountName") != want {
					t.Errorf("group %s has %s, a read of the member gives %d entries, first %s", group, want, len(people), people[0].GetAttributeValue("sAMAccountName"))
				}
			}
			if _, err := c.Search(ldap.NewSearchRequest("cn=Sam Smith,ou=users,ou=app,dc=aldap", ldap.ScopeBaseObject, 0, 0, 0, false, "(objectClass=*)", nil, nil)); !ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				t.Errorf("a name of two people: %v", err)
			}
		})
	}
}
