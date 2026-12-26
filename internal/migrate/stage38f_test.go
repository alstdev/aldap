package migrate

import (
	"encoding/base64"
	"fmt"
	"slices"
	"testing"

	"aldap/internal/directory"
)

// TestStage38f_LookAlikeNames: names of a file that LDAP reads as the name
// of a group or a unit here are refused in the report and add nobody to it;
// so are such addresses. The rest of the file is imported.
func TestStage38f_LookAlikeNames(t *testing.T) {
	f := newFixture(t)
	parent, name := f.topID(t, "groups"), "admins"
	admins, err := f.d.CreateGroup(directory.GroupInput{CN: &name, Parent: &parent}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	refused := func(rep *Report, kind, name, field string) {
		t.Helper()
		if !slices.ContainsFunc(rep.Skipped, func(it Item) bool {
			return it.Kind == kind && it.Name == name && it.Reason == ReasonInvalid && it.Field == field
		}) {
			t.Errorf("%s %+q is not refused: %+v", kind, name, rep.Skipped)
		}
	}
	o := Options{Format: FormatCSV, Update: true}
	rep := f.apply(t, "uid,sn,mail,groups\nann,E,ann@example.org,admin\uff53;staff\nbob,E,\uff41nn@example.org,staff\n", o)
	refused(rep, KindGroup, "admin\uff53", "cn")
	if mail := f.users(t)["bob"].Mail; mail != "" || !slices.ContainsFunc(rep.NotMoved, func(m NotMoved) bool { return m.Attr == "mail" }) {
		t.Errorf("the address of bob: %+q, %+v", mail, rep.NotMoved)
	}
	if rep.Users.Create != 2 || !slices.ContainsFunc(rep.Created, func(it Item) bool { return it.Kind == KindGroup && it.Name == "staff" }) {
		t.Errorf("the rest: %+v, created %+v", rep.Users, rep.Created)
	}
	// The same names as the entries of a directory.
	b64 := func(v string) string { return base64.StdEncoding.EncodeToString([]byte(v)) }
	unit, group := "\uff50eople", "admin\u017f"
	rep = f.apply(t, fmt.Sprintf(`version: 1

dn:: %s
objectClass: organizationalUnit
ou:: %s

dn: uid=eve,ou=people,dc=example,dc=org
objectClass: inetOrgPerson
uid: eve
cn: Eve Example
sn: Example

dn:: %s
objectClass: groupOfNames
cn:: %s
member: uid=eve,ou=people,dc=example,dc=org
`, b64("ou="+unit+",dc=example,dc=org"), b64(unit), b64("cn="+group+",ou=groups,dc=example,dc=org"), b64(group)), Options{Format: FormatLDIF, Update: true})
	refused(rep, KindGroup, group, "cn")
	refused(rep, KindUnit, unit, "ou")
	if g, err := f.d.Group(admins.ID); err != nil || len(g.Members) != 0 || g.CN != "admins" {
		t.Errorf("the group: %s %+v %v", g.CN, g.Members, err)
	}
}
