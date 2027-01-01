package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/directory"
)

// TestStage26d_DeleteRestore covers TESTING 111 through the daemon: a user
// or a group marked for deletion is gone for applications at once, its
// user cannot sign in, and a restore brings it back whole, own password
// and membership included; a mass action over more accounts than
// privacy.mass_guard changes nothing until this list is confirmed.
func TestStage26d_DeleteRestore(t *testing.T) {
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "memberOf", "objectClass"}, "[privacy]\ngrace_days = 14\nmass_guard = 2\n")
	ids := ownTree(t, r, time.Now().Add(time.Hour))
	d := r.d.state.vault.dir
	r.setOwnPassword(t, "ann", annOwn)
	c := r.ldaps(t)
	if err := c.Bind(tClientDN, clientPassword); err != nil {
		t.Fatalf("client bind: %v", err)
	}
	everyone := func() []string { return ownMembers(t, c) }
	member := func(uid string) string { return "cn=" + uid + "," + ownVirtualUsers }
	visible := func(uid string) bool { return len(search(t, c, ownVirtualUsers, "(uid="+uid+")").Entries) == 1 }
	if !visible("ann") || !slices.Contains(everyone(), member("ann")) || r.userBind(t, "ann", annOwn) != nil {
		t.Fatal("ann is not there before the test")
	}

	// A marked user: not in any answer, any group or any sign-in. The
	// sign-in is tried as eve: a refused pair of account and password is
	// refused again for negative_cache_ttl (SPEC §4.3), restored or not.
	r.setOwnPassword(t, "eve", annOwn)
	for _, uid := range []string{"ann", "eve"} {
		if _, err := d.DeleteUser(ids[uid], nil, "test"); err != nil {
			t.Fatal(err)
		}
		if visible(uid) || slices.Contains(everyone(), member(uid)) {
			t.Errorf("a marked user is seen by the application: %s", uid)
		}
		if _, err := r.d.findCopyAccount(uid); err == nil {
			t.Errorf("a marked user is an account of the admin panel and the user page: %s", uid)
		}
	}
	if err := r.userBind(t, "eve", annOwn); ldapCode(err) != ldap.LDAPResultInvalidCredentials {
		t.Errorf("bind of a marked user: %v", err)
	}
	r.wantEvent(t, "bind_fail", "unknown_account")
	// Its name stays taken while it is kept.
	if _, err := d.CreateUser(directory.UserInput{UID: sptr("ann"), SN: sptr("Other"), Parent: sptr(ids["people"])}, "test"); !errors.Is(err, directory.ErrExists) {
		t.Errorf("the name of a marked user is given again: %v", err)
	}

	// Restored whole: the same entry, its groups and its own password.
	u, err := d.RestoreUser(ids["ann"], "test")
	if err != nil || u.ID != ids["ann"] || u.Mail != "ann@example.org" {
		t.Fatalf("restore: %+v %v", u, err)
	}
	if !visible("ann") || !slices.Contains(everyone(), member("ann")) {
		t.Errorf("the restored user is not back with its group")
	}
	if err := r.userBind(t, "ann", annOwn); err != nil {
		t.Errorf("bind after a restore: %v", err)
	}
	if _, err := d.RestoreUser(ids["eve"], "test"); err != nil {
		t.Fatal(err)
	}

	// A marked group: bob, a member through team only, leaves the group of
	// the application and comes back with it.
	if _, err := d.DeleteGroup(ids["team"], nil, "test"); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(everyone(), member("bob")) || !visible("bob") {
		t.Errorf("a marked group still gives its members: %v", everyone())
	}
	if _, err := d.RestoreGroup(ids["team"], "test"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(everyone(), member("bob")) {
		t.Errorf("the restored group lost its members: %v", everyone())
	}

	// A mass action over three accounts, more than mass_guard = 2.
	in := directory.BulkInput{Action: directory.BulkDisable, IDs: []string{ids["ann"], ids["bob"], ids["eve"]}}
	_, err = d.Bulk(in, "test")
	var ce *directory.BulkConfirmError
	if !errors.As(err, &ce) || ce.Count != 3 || len(ce.Items) != 3 {
		t.Fatalf("mass action without a confirmation: %v", err)
	}
	if !visible("ann") || !visible("bob") || !visible("eve") {
		t.Fatal("a mass action changed accounts before its confirmation")
	}
	in.Confirm = ce.Token
	res, err := d.Bulk(in, "test")
	if err != nil || len(res.Changed) != 3 {
		t.Fatalf("confirmed mass action: %+v %v", res, err)
	}
	if visible("ann") || visible("bob") || visible("eve") {
		t.Errorf("disabled accounts are seen by the application")
	}

	r.d.state.bus.Flush()
	logs := r.logs.String()
	for _, action := range []string{`"action":"delete"`, `"action":"restore"`, `"action":"disable"`} {
		if !strings.Contains(logs, action) {
			t.Errorf("no dir_changed with %s", action)
		}
	}
	checkAllEvents(t, logs)
	if strings.Contains(logs, annOwn) || strings.Contains(logs, ce.Token) {
		t.Errorf("a password or a confirmation is in the output")
	}
}
