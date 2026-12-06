package vdir

import (
	"context"
	"sort"
	"strings"
	"testing"

	"aldap/internal/config"
	"aldap/internal/ldapfilter"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

func TestEntryMatches(t *testing.T) {
	e := &entry{dn: "cn=x"}
	e.add("cn", "Alice Adams")
	e.add("mail", "alice@test.aldap", "Alice.Adams@corp.local")
	e.add("userAccountControl", "514")
	e.add("age", "42")
	e.add("name", "beta")
	e.add("member", "CN=Bob Brown, OU=Office, DC=test, DC=aldap")
	e.add("objectCategory", "CN=Person,CN=Schema,CN=Configuration,DC=test,DC=aldap")
	for _, tc := range []struct {
		filter string
		want   bool
	}{
		{"(objectClass=*)", true}, {"(cn=*)", true}, {"(sn=*)", false},
		{"(cn=alice adams)", true}, {"(cn~=alice adams)", true}, {"(cn=alice)", false},
		{"(mail=ALICE.ADAMS@corp.local)", true}, {"(mail=*@corp.local)", true}, {"(mail=al*ms*)", true}, {"(mail=*zz*)", false},
		{"(cn=A*e*ms)", true}, {"(cn=A*x)", false},
		{"(age>=42)", true}, {"(age>=43)", false}, {"(age<=42)", true}, {"(age<=41)", false}, {"(age>=4)", true},
		{"(name>=alpha)", true}, {"(name<=alpha)", false}, {"(nope>=1)", false},
		{"(userAccountControl:1.2.840.113556.1.4.803:=2)", true}, {"(userAccountControl:1.2.840.113556.1.4.803:=4)", false},
		{"(userAccountControl:1.2.840.113556.1.4.804:=6)", true}, {"(userAccountControl:1.2.840.113556.1.4.804:=8)", false},
		{"(userAccountControl:1.2.840.113556.1.4.803:=x)", false}, {"(cn:1.2.840.113556.1.4.803:=2)", false},
		{"(cn:caseIgnoreMatch:=alice adams)", false}, {"(cn:=alice adams)", true}, {"(:1.2.3:=x)", false},
		{"(member=cn=bob brown,ou=office,dc=test,dc=aldap)", true}, {"(member=cn=bob,ou=office,dc=test,dc=aldap)", false}, {"(member=not a dn)", false},
		{"(objectCategory=person)", true}, {"(objectCategory=group)", false}, {"(objectCategory=CN=Person,CN=Schema,CN=Configuration,DC=test,DC=aldap)", true},
		{"(&(cn=*)(age>=1))", true}, {"(|(sn=*)(age>=1))", true}, {"(!(age>=1))", false}, {"(&)", true}, {"(|)", false},
	} {
		f, err := ldapfilter.Parse(tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.filter, err)
		}
		if got := e.matches(f); got != tc.want {
			t.Errorf("%s = %v, want %v", tc.filter, got, tc.want)
		}
	}
	if !e.matches(nil) {
		t.Error("nil filter")
	}
	e.set("mail")
	if e.get("mail") != nil {
		t.Error("set without values must remove")
	}
	e.set("new", "v")
	if e.get("new")[0] != "v" {
		t.Error("set adds")
	}
}

// TestEntryEvaluate: an extensible match with a rule the matcher does not
// implement is Undefined (RFC 4511), so NOT of it does not match either
// (audit Stage 16, F4: an in-chain exclude_filter in mock mode).
func TestEntryEvaluate(t *testing.T) {
	e := &entry{dn: "cn=x"}
	e.add("sn", "Adams")
	e.add("userAccountControl", "514")
	e.add("memberOf", "CN=Blocked,CN=Users,DC=test,DC=aldap")
	const chain = "(memberOf:1.2.840.113556.1.4.1941:=CN=Blocked,CN=Users,DC=test,DC=aldap)"
	for _, tc := range []struct {
		filter string
		want   tri
	}{
		{"(sn=Adams)", triTrue}, {"(sn=x)", triFalse}, {"(!(sn=x))", triTrue},
		{chain, triUndefined}, {"(!" + chain + ")", triUndefined},
		{"(&(sn=Adams)(!" + chain + "))", triUndefined}, {"(&(sn=x)(!" + chain + "))", triFalse},
		{"(|(sn=Adams)" + chain + ")", triTrue}, {"(|(sn=x)" + chain + ")", triUndefined},
		{"(!(!" + chain + "))", triUndefined},
		{"(userAccountControl:1.2.840.113556.1.4.803:=2)", triTrue}, {"(!(userAccountControl:1.2.840.113556.1.4.803:=2))", triFalse},
		{"(sn:=adams)", triTrue}, {"(&)", triTrue}, {"(|)", triFalse}, {"(!(|))", triTrue},
	} {
		f, err := ldapfilter.Parse(tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.filter, err)
		}
		if got := e.evaluate(f); got != tc.want {
			t.Errorf("evaluate(%s) = %d, want %d", tc.filter, got, tc.want)
		}
	}
	if e.evaluate(nil) != triTrue {
		t.Error("nil filter")
	}
}

// TestMock_ExcludeSpellings: the mock excludes what a directory would for
// an exclude_filter written with :dn:, an OID or a long attribute name,
// a rule-less extensible match or other spacing, and shows nobody for a
// term it cannot evaluate (Stage 16 re-audit V4: such terms were False,
// so their NOT let the entries in).
func TestMock_ExcludeSpellings(t *testing.T) {
	m := &Mock{base: "dc=x"}
	for _, row := range []map[string]any{
		{"dn": "cn=eve,ou=Contractors,dc=x", "cn": "eve", "sAMAccountName": "eve"},
		{"dn": "cn=mal,dc=x", "cn": "mal", "ou": "Contractors", "sAMAccountName": "mal"},
		{"dn": "cn=tim,dc=x", "cn": "tim", "employeeType": "Contractor ", "sAMAccountName": "tim"},
		{"dn": "cn=sam,dc=x", "cn": "sam", "employeeType": "Contr  actor", "sAMAccountName": "sam"},
		{"dn": "cn=kim,dc=x", "cn": "kim", "employeeType": "Employee", "sAMAccountName": "kim"},
	} {
		if err := m.add(row); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ exclude, want string }{
		{"(ou:dn:=Contractors)", "kim,sam,tim"},
		{"(OU:DN:=contractors)", "kim,sam,tim"},
		{"(organizationalUnitName=Contractors)", "eve,kim,sam,tim"},
		{"(2.5.4.11=Contractors)", "eve,kim,sam,tim"},
		{"(ou:=Contractors)", "eve,kim,sam,tim"},
		{"(employeeType=Contractor)", "eve,kim,mal,sam"},
		{"(employeeType=Contr actor)", "eve,kim,mal,tim"},
		{"(employeeType=Contr*)", "eve,kim,mal"},
		{"(2.16.840.1.113730.3.1.4=Employee)", "eve,mal,sam,tim"},
		{"(1.2.3.4=x)", ""},
		{"(ou:dn:2.5.13.2:=Contractors)", ""},
		{"(ou:1.2.3.4:=Contractors)", ""},
	} {
		if got := mockVisible(t, m, c.exclude); got != c.want {
			t.Errorf("exclude_filter %s: mock returns %s, want %s", c.exclude, got, c.want)
		}
	}
}

// mockVisible returns the sorted sAMAccountName values the mock returns for
// a profile with exclude_filter exclude.
func mockVisible(t *testing.T, m *Mock, exclude string) string {
	t.Helper()
	p := config.DefaultProfile()
	p.Mode = "mock"
	p.Listen = []string{":636"}
	p.VirtualBase = vb
	p.Bases = []string{"dc=x"}
	p.Filter = "(objectClass=user)"
	p.ExcludeFilter = exclude
	p.RDNAttr = "sAMAccountName"
	p.Attrs.Allow = []string{"sAMAccountName"}
	rules, err := profile.Compile("m", p, nil, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
	if err != nil {
		t.Fatalf("%s: %v", exclude, err)
	}
	ff, err := rules.Restrict(0, nil)
	if err != nil {
		t.Fatal(err)
	}
	r, err := m.Search(context.Background(), upstream.SearchRequest{Base: "dc=x", Scope: upstream.ScopeSub, Filter: ff})
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(r.Entries))
	for _, e := range r.Entries {
		got = append(got, e.First("samaccountname"))
	}
	sort.Strings(got)
	return strings.Join(got, ",")
}

// TestMock_RulelessDNExclude: a rule-less extensible match on a DN-syntax
// attribute or objectCategory compares as the equality does (as DNs, by
// class name), the values held under every name of an attribute count,
// and an assertion that is no DN is Undefined, so the mock excludes what a
// directory would (Stage 16 third pass, W2: such terms compared as strings
// were False, so their NOT let the entries in).
func TestMock_RulelessDNExclude(t *testing.T) {
	m := &Mock{base: "dc=x"}
	for _, row := range []map[string]any{
		{"dn": "cn=eve,dc=x", "cn": "eve", "commonName": "Eve Adams", "sAMAccountName": "eve",
			"memberOf": "CN=Blocked,OU=Groups,DC=x", "manager": "CN=Boss,OU=People,DC=x",
			"objectCategory": "CN=Person,CN=Schema,CN=Configuration,DC=x"},
		{"dn": "cn=kim,dc=x", "cn": "kim", "sAMAccountName": "kim"},
	} {
		if err := m.add(row); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ exclude, want string }{
		{"(memberOf=CN=Blocked, OU=Groups, DC=x)", "kim"},
		{"(memberOf=commonName=Blocked,OU=Groups,DC=x)", "kim"},
		{"(memberOf:=CN=Blocked,OU=Groups,DC=x)", "kim"},
		{"(memberOf:=CN=Blocked, OU=Groups, DC=x)", "kim"},
		{"(memberOf:=commonName=Blocked,OU=Groups,DC=x)", "kim"},
		{"(memberOf:=cn=blocked,ou=groups,dc=x )", "kim"},
		{"(manager:=CN=Boss, OU=People, DC=x)", "kim"},
		{"(objectCategory=person)", "kim"},
		{"(objectCategory:=person)", "kim"},
		{"(cn=Eve Adams)", "kim"},
		{"(commonName=eve)", "kim"},
		{"(2.5.4.3:=eve adams)", "kim"},
		{"(memberOf=CN=Other,OU=Groups,DC=x)", "eve,kim"},
		{"(memberOf:=CN=Other,OU=Groups,DC=x)", "eve,kim"},
		{"(memberOf=not a dn)", ""},
		{"(memberOf:=not a dn)", ""},
		{"(manager=not a dn)", ""},
		{"(:2.5.13.2:=eve)", ""},
	} {
		if got := mockVisible(t, m, c.exclude); got != c.want {
			t.Errorf("exclude_filter %s: mock returns %s, want %s", c.exclude, got, c.want)
		}
	}
	e := m.entries[0].e
	for _, tc := range []struct {
		filter string
		want   tri
	}{
		{"(memberOf:=CN=Blocked, OU=Groups, DC=x)", triTrue},
		{"(memberOf:=CN=Other,OU=Groups,DC=x)", triFalse},
		{"(memberOf:=not a dn)", triUndefined},
		{"(objectCategory:=person)", triTrue},
		{"(commonName=EVE)", triTrue},
		{"(:2.5.13.2:=eve)", triUndefined},
	} {
		f, err := ldapfilter.Parse(tc.filter)
		if err != nil {
			t.Fatalf("%s: %v", tc.filter, err)
		}
		if got := e.evaluate(f); got != tc.want {
			t.Errorf("evaluate(%s) = %d, want %d", tc.filter, got, tc.want)
		}
	}
}
