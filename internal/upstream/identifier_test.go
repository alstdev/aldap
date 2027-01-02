package upstream

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

// TestCheck_Identifier is TESTING.md 672: the check reads the identifiers of
// people with the service account and says what it does not see; an
// application without people, or a check without applications, is no error.
func TestCheck_Identifier(t *testing.T) {
	t.Parallel()
	const uuid = "6f1c1f0e-0000-4000-8000-0000000000b0"
	entry := func(attr string, values ...string) *ldap.Entry {
		return ldap.NewEntry("uid=x,dc=x", map[string][]string{attr: values})
	}
	for name, c := range map[string]struct {
		kind    string
		entries []*ldap.Entry
		err     error
		ok      bool
		warn    bool
		msg     string
	}{
		"all":              {"generic", []*ldap.Entry{entry("entryUUID", uuid), entry("entryUUID", strings.ToUpper(uuid))}, nil, true, false, "dc=x: entryUUID of the 2 people read"},
		"none":             {"generic", []*ldap.Entry{entry("cn", "a"), entry("cn", "b")}, nil, false, false, "the service account sees entryUUID of none of the 2 people read"},
		"some":             {"generic", []*ldap.Entry{entry("entryUUID", uuid), entry("cn", "b"), entry("entryUUID", "E-1001")}, nil, true, true, "the service account sees no entryUUID of 2 of the 3 people read"},
		"two values":       {"generic", []*ldap.Entry{entry("entryUUID", uuid, "7"+uuid[1:])}, nil, false, false, "of none of the 1 people read"},
		"nobody":           {"generic", nil, nil, true, false, "no people found, so their entryUUID is not checked"},
		"refused":          {"generic", nil, ldap.NewError(ldap.LDAPResultInsufficientAccessRights, errors.New("no")), false, false, "Insufficient Access Rights"},
		"Active Directory": {"ad", []*ldap.Entry{entry("objectGUID", "0123456789abcdef")}, nil, true, false, "objectGUID of the 1 people read"},
		"ad, other length": {"ad", []*ldap.Entry{entry("objectGUID", "0123")}, nil, false, false, "sees objectGUID of none"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg := testConfig("ldap://a")
			cfg.Kind = c.kind
			u, fss, _ := newFake(t, cfg, 0)
			fss[0].entries, fss[0].searchErr = c.entries, c.err
			var got []Finding
			for _, f := range u.Check(context.Background(), nil, People{Base: "dc=x", Filter: "(uid=*)"}) {
				if f.Check == "identifier" {
					got = append(got, f)
				}
			}
			if len(got) != 1 || got[0].Server != "ldap://a:389" || got[0].OK != c.ok || got[0].Warn != c.warn || !strings.Contains(got[0].Msg, c.msg) {
				t.Fatalf("%+v, want ok %v, warn %v, %q", got, c.ok, c.warn, c.msg)
			}
			if req := fss[0].lastReq; req.BaseDN != "dc=x" || req.Filter != "(uid=*)" || req.SizeLimit != checkedPeople || len(req.Attributes) != 1 {
				t.Errorf("the request: %+v", req)
			}
			for _, f := range u.Check(context.Background(), nil) {
				if f.Check == "identifier" {
					t.Errorf("without an application: %+v", f)
				}
			}
		})
	}
}
