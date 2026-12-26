package main

import (
	"context"
	"slices"
	"testing"

	"aldap/internal/directory"
	"aldap/internal/ldapfilter"
	"aldap/internal/migrate"
	"aldap/internal/upstream"
)

// oldServer has one person, locked there by an administrator. It answers as
// RFC 4511 §4.5.1.8 says: the operational attribute with the lock comes when
// it is named.
type oldServer struct{}

// oldServerHash is a salted SHA-1 of oldServerPhrase.
const (
	oldServerPhrase = "quiet harbor at dawn"
	oldServerHash   = "{SSHA}XBqGplqUPKnXVRA2BpZtfC41zXwBAgMEBQYHCA=="
)

func (oldServer) Search(_ context.Context, req upstream.SearchRequest) (*upstream.Result, error) {
	if req.Filter.Value != "inetOrgPerson" {
		return &upstream.Result{}, nil
	}
	at := map[string][]string{"objectclass": {"inetOrgPerson"}, "uid": {"left"}, "cn": {"left"}, "sn": {"Example"},
		"userpassword": {oldServerHash}, "entryuuid": {"a0000000-0000-4000-8000-000000000003"}}
	if slices.Contains(req.Attrs, "pwdAccountLockedTime") {
		at["pwdaccountlockedtime"] = []string{"000001010000Z"}
	}
	return &upstream.Result{Entries: []upstream.Entry{{DN: "uid=left,ou=people,dc=example,dc=org", Attrs: at}}}, nil
}

// TestStage38f_LockedOnTheOldServer: a person the previous server refuses
// does not sign in here with the password moved from it; enabled here, the
// person does.
func TestStage38f_LockedOnTheOldServer(t *testing.T) {
	// The same password is tried before and after the person is enabled.
	r := startOwnAppWith(t, []string{"uid", "cn"}, "[ratelimit]\nnegative_cache_ttl = \"1ms\"\n")
	class := func(v string) *ldapfilter.Filter {
		return &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "objectClass", Value: v}
	}
	src := &migrate.Source{Server: oldServer{}, URL: "ldaps://ldap.example.org", Kind: "generic", BaseDN: "dc=example,dc=org",
		Users: class("inetOrgPerson"), Groups: class("groupOfNames"), KeepTree: true}
	im := r.d.state.vault.importer(func() *migrate.Source { return src })
	o := migrate.Options{Format: migrate.FormatLDAP}
	res, err := im.Check(t.Context(), nil, o, "admin")
	if err != nil {
		t.Fatal(err)
	}
	out, err := im.Apply(t.Context(), nil, o, "admin", res.Confirm)
	if err != nil {
		t.Fatal(err)
	}
	if rep := out.Report; len(rep.Created) != 1 || rep.Passwords.Stored != 1 || rep.State == nil || rep.State.Disabled != 1 {
		t.Fatalf("the import: created %+v, passwords %+v, state %+v", rep.Created, rep.Passwords, rep.State)
	}
	if err := r.userBind(t, "left", oldServerPhrase); err == nil {
		t.Fatal("the person locked on the previous server signs in with the password moved from it")
	}
	enabled := false
	updateUser(t, r, "left", directory.UserInput{Disabled: &enabled})
	if err := r.userBind(t, "left", oldServerPhrase); err != nil {
		t.Fatalf("enabled here: %v", err)
	}
}
