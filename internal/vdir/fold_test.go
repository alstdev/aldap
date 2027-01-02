package vdir

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/listener"
	"aldap/internal/profile"
	"aldap/internal/upstream"
)

// foldDir is a directory that compares DNs with go-ldap's EqualFold
// (Unicode simple case folding, as RFC 4518 caseIgnoreMatch).
type foldDir struct {
	entries []*entry
	pw      map[string]string
}

func (d *foldDir) Name() string { return "fold" }

func (d *foldDir) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	base, err := ldap.ParseDN(req.Base)
	if err != nil {
		return nil, ldap.NewError(ldap.LDAPResultNoSuchObject, err)
	}
	res := &upstream.Result{Pages: 1, Server: "fold"}
	for _, e := range d.entries {
		edn, err := ldap.ParseDN(e.dn)
		if err != nil {
			continue
		}
		in := edn.EqualFold(base)
		if req.Scope != upstream.ScopeBase {
			in = in || base.AncestorOfFold(edn)
		}
		if in && e.evaluate(req.Filter) == triTrue {
			res.Entries = append(res.Entries, mockProject(e, req.Attrs))
		}
	}
	return res, nil
}

func (d *foldDir) BindPerson(ctx context.Context, p upstream.Person, pw string) (upstream.Entry, error) {
	return upstream.Entry{DN: p.DN}, d.UserBind(ctx, p.DN, pw)
}

func (d *foldDir) UserBind(_ context.Context, name, pw string) error {
	n, err := ldap.ParseDN(name)
	if err != nil {
		return &upstream.BindError{Reason: upstream.ReasonUnknownAccount}
	}
	for _, e := range d.entries {
		if edn, err := ldap.ParseDN(e.dn); err == nil && edn.EqualFold(n) {
			if d.pw[e.dn] == pw {
				return nil
			}
			return &upstream.BindError{Reason: upstream.ReasonInvalidPassword}
		}
	}
	return &upstream.BindError{Reason: upstream.ReasonUnknownAccount}
}

func foldUser(dn, sam string) *entry {
	e := &entry{dn: dn}
	e.add("objectClass", "top", "person", "organizationalPerson", "user")
	e.add("objectCategory", "CN=Person,CN=Schema,CN=Configuration,DC=test,DC=aldap")
	e.add("sAMAccountName", sam)
	e.add("userPrincipalName", sam+"@test.aldap")
	e.add("userAccountControl", "512")
	e.add("objectGUID", sam+"-guid")
	return e
}

// TestBind_TurkishIOutsideBase: an account in OU=Kıev or OU=Kİev,
// which a directory with simple case folding keeps apart from OU=Kiev, does
// not pass require_membership of a profile whose base is OU=Kiev; one in
// OU=Kiev does (Stage 16 re-audit V2: ALDAP folded both letters to i).
func TestBind_TurkishIOutsideBase(t *testing.T) {
	for _, c := range []struct {
		ou string
		ok bool
	}{
		{"OU=Kiev", true},
		{"OU=KIEV", true},
		{"OU=Kıev", false},
		{"OU=Kİev", false},
		{"OU=Kxev", false},
	} {
		dn := "CN=eve," + c.ou + ",DC=test,DC=aldap"
		dir := &foldDir{entries: []*entry{foldUser(dn, "eve")}, pw: map[string]string{dn: "e"}}
		p := baseProfile()
		p.Bases = []string{"OU=Kiev,DC=test,DC=aldap"}
		p.UserBind.RequireMembership = true
		rules, err := profile.Compile("app", p, &config.Upstream{Kind: "ad", BaseDN: "DC=test,DC=aldap"}, profile.Options{ClientPassword: clientPW, Argon2: fastArgon})
		if err != nil {
			t.Fatal(err)
		}
		ev := &sink{}
		d := New(rules, dir, Options{Logger: slog.New(slog.DiscardHandler), Events: ev, Guard: testGuard(t, ev, nil), Sleep: func(context.Context, time.Duration) {}})
		res := d.Bind(context.Background(), &listener.Conn{}, `TEST\eve`, []byte("e"))
		if (res.Code == 0) != c.ok {
			t.Errorf("%s: bind code %d, want ok=%v (%+v)", c.ou, res.Code, c.ok, ev.last(events.BindOK))
		}
	}
}
