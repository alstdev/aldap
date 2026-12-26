package ldapfilter

import "testing"

// TestStage38f_CanonicalTellsNamesApart is TESTING.md 550: names that
// differ have different canonical texts and are not equal, whatever
// characters their values hold; one name written in two ways has one.
func TestStage38f_CanonicalTellsNamesApart(t *testing.T) {
	parse := func(s string) *DN {
		t.Helper()
		d, err := ParseDN(s)
		if err != nil {
			t.Fatalf("%s: %v", s, err)
		}
		return d
	}
	for _, tt := range []struct {
		name, a, b string
		same       bool
	}{
		{"comma in a value", `uid=bob,ou=it,dc=example,dc=org`, `uid=bob\,ou\=it,dc=example,dc=org`, false},
		{"plus in a value", `cn=bob+uid=b,dc=example,dc=org`, `cn=bob\+uid\=b,dc=example,dc=org`, false},
		{"two parts of an RDN", `cn=a+ou=b\+uid\=c,dc=example,dc=org`, `cn=a\+ou\=b+uid=c,dc=example,dc=org`, false},
		{"backslash in a value", `cn=a\\,dc=example,dc=org`, `cn=a\\\\,dc=example,dc=org`, false},
		{"backslash before a comma", `cn=a\\,ou=it,dc=example,dc=org`, `cn=a\\\,ou\=it,dc=example,dc=org`, false},
		{"escaped in two ways", `cn=Hill\, Vera,dc=example,dc=org`, `CN=hill\2C vera,DC=example,DC=org`, true},
		{"equals sign with and without a backslash", `cn=a\=b,dc=example,dc=org`, `cn=a=b,dc=example,dc=org`, true},
		{"parts in another order", `cn=a+uid=b,dc=example,dc=org`, `uid=b+cn=a,dc=example,dc=org`, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, b := parse(tt.a), parse(tt.b)
			if got := a.Canonical() == b.Canonical(); got != tt.same {
				t.Errorf("one canonical text: %v, want %v: %q, %q", got, tt.same, a.Canonical(), b.Canonical())
			}
			if a.Equal(b) != tt.same || b.Equal(a) != tt.same {
				t.Errorf("Equal: %v, want %v", a.Equal(b), tt.same)
			}
			if !tt.same && (a.IsUnder(b) || b.IsUnder(a)) {
				t.Error("one name stands under the other")
			}
		})
	}
}

// TestStage38f_FormerCanonical: the text of the former versions is told
// where it was another one.
func TestStage38f_FormerCanonical(t *testing.T) {
	for in, want := range map[string]string{
		`UID=Bob\,OU\=IT,DC=example,DC=org`: "uid=bob,ou=it,dc=example,dc=org",
		`cn=a\+b,dc=org`:                    "cn=a+b,dc=org",
		`cn=a\\b,dc=org`:                    `cn=a\b,dc=org`,
		`cn=a\#b,dc=org`:                    "",
		`cn=Vera Hill,dc=org`:               "",
		``:                                  "",
	} {
		d, err := ParseDN(in)
		if err != nil {
			t.Fatal(err)
		}
		text, differs := d.FormerCanonical()
		if differs != (want != "") || differs && text != want {
			t.Errorf("%s: %q, %v, want %q", in, text, differs, want)
		}
	}
	if text, differs := (*DN)(nil).FormerCanonical(); text != "" || differs {
		t.Errorf("no DN: %q, %v", text, differs)
	}
}
