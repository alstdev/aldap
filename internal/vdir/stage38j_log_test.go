package vdir

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"aldap/internal/applog"
	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/testdir"
)

// TestLog_NamesNobody (TESTING 644, N112): two people of one name collide in
// the virtual tree, and the lines about it name neither of them, at the
// level debug too.
func TestLog_NamesNobody(t *testing.T) {
	t.Parallel()
	namesake := func(n int) *testdir.Entry {
		return &testdir.Entry{DN: fmt.Sprintf("CN=Ivan Petrenko %d,OU=Office,DC=test,DC=aldap", n), Attrs: []testdir.Attribute{
			{Name: "objectClass", Values: []string{"top", "person", "organizationalPerson", "user"}},
			{Name: "cn", Values: []string{fmt.Sprintf("Ivan Petrenko %d", n)}}, {Name: "sn", Values: []string{"Petrenko"}},
			{Name: "displayName", Values: []string{"Ivan Petrenko"}}, {Name: "sAMAccountName", Values: []string{fmt.Sprint("ipetrenko", n)}},
			{Name: "userPrincipalName", Values: []string{fmt.Sprintf("ipetrenko%d@test.aldap", n)}},
			{Name: "objectCategory", Values: []string{"CN=Person,CN=Schema,CN=Configuration,DC=test,DC=aldap"}},
			{Name: "userAccountControl", Values: []string{"512"}}, {Name: "objectGUID", Values: []string{fmt.Sprint("petrenko-guid-000", n)}},
		}}
	}
	f := newFixture(t, func(p *config.Profile) { p.RDNAttr = "displayName" }, testdir.WithEntries(namesake(1), namesake(2)))
	var buf bytes.Buffer
	f.d.log = applog.New(&buf, applog.Settings{Level: -4, JSON: true}, nil).Logger()
	f.search(t, usersDN, listener.ScopeOne, "(sn=Petrenko)")
	f.search(t, "cn=Ivan Petrenko,"+usersDN, listener.ScopeBase, "(objectClass=*)")
	got := buf.String()
	for _, want := range []string{"virtual RDN collision", "names none of them", `"rdn_attr":"displayName"`, `"conn_id":`} {
		if !strings.Contains(got, want) {
			t.Errorf("no %s in the log:\n%s", want, got)
		}
	}
	if low := strings.ToLower(got); strings.Contains(low, "petrenko") {
		t.Errorf("a name in the log:\n%s", got)
	}
}
