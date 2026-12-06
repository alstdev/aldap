package vdir

import (
	"testing"

	"aldap/internal/ldapfilter"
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
