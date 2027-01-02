package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/identity"
	"aldap/internal/privacy"
)

// formedCopy registers a request for a copy by letter, forms the copy and
// returns its text.
func formedCopy(t *testing.T, r *running, account string) string {
	t.Helper()
	c := r.controller()
	rq, err := c.RegisterRequest(logCtx(), api.DataRequestNew{Account: account, Type: privacy.ReqCopy, Note: "A letter."}, "keeper")
	if err != nil {
		t.Fatalf("the letter of %s: %v", account, err)
	}
	if _, err := c.FormCopy(logCtx(), rq.ID, privacy.LangEN, "keeper"); err != nil {
		t.Fatal(err)
	}
	raw, err := r.d.state.vault.priv.ReadCopy(logCtx(), rq.ID, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	_, body, _ := strings.Cut(string(raw), "<body")
	return body
}

// TestStage38f_MarkedPerson: a person marked for deletion is kept whole for
// the term of a mistake. A letter of such a person is registered, the copy
// of data holds everything that is kept, and the log on the card is there.
func TestStage38f_MarkedPerson(t *testing.T) {
	r, _, us := privacyAppWith(t, "change_values_days = 30\n", "ann", "bea")
	v, c, id := r.d.state.vault, r.controller(), us[0].ID
	for _, mail := range []string{"ann@example.org", "ann.adams@example.org"} {
		if _, err := v.dir.UpdateUser(id, directory.UserInput{Mail: sptr(mail), Title: sptr("Clerk")}, "keeper"); err != nil {
			t.Fatal(err)
		}
	}
	r.syncCopy(t)
	u, err := v.dir.DeleteUser(id, nil, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	for _, name := range []string{"ann", "ANN", "ann.adams@example.org", u.DN, identity.UUIDKey(id)} {
		if p, err := r.d.personOf(logCtx(), name); err != nil || p != (person{key: identity.UUIDKey(id), account: "ann", name: "Person ann", dirID: id}) {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	for _, name := range []string{"nobody", "ann@example.org"} {
		if p, err := r.d.personOf(logCtx(), name); !errors.Is(err, api.ErrNotFound) {
			t.Errorf("%s: %+v, %v", name, p, err)
		}
	}
	doc := formedCopy(t, r, "ann")
	for _, want := range []string{"Person ann", "Clerk", "ann.adams@example.org", "ann@example.org", ">Marked for deletion</"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the copy lacks %q", want)
		}
	}
	for _, not := range []string{"No access", ">Active</", "Person bea"} {
		if strings.Contains(doc, not) {
			t.Errorf("the copy has %q", not)
		}
	}
	log, err := c.UserLog(logCtx(), "ann", 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	acts := make([]string, 0, len(log.Entries))
	for _, e := range log.Entries {
		acts = append(acts, e.Action)
	}
	for _, want := range []string{privacy.ActCollect, privacy.ActChange, privacy.ActRestrict, privacy.ActRequest} {
		if !slices.Contains(acts, want) {
			t.Errorf("the log lacks %s: %q", want, acts)
		}
	}
	l, err := c.DataRequests(logCtx(), api.RequestsClosed)
	if err != nil || len(l.Items) != 1 || l.Items[0].Name != "Person ann" || l.Items[0].DirID != id {
		t.Errorf("the list of requests: %+v, %v", l, err)
	}
}

// TestStage38f_MarkedPersonsOfOneMail: a name of two people marked for
// deletion denotes neither.
func TestStage38f_MarkedPersonsOfOneMail(t *testing.T) {
	t.Setenv("ALDAP_DIRECTORY_LOCAL_UNIQUE_MAIL", "false")
	r, _, us := privacyAppWith(t, "", "ann", "bea")
	v := r.d.state.vault
	for i := range us {
		if _, err := v.dir.UpdateUser(us[i].ID, directory.UserInput{Mail: sptr("office@example.org")}, "keeper"); err != nil {
			t.Fatal(err)
		}
		if _, err := v.dir.DeleteUser(us[i].ID, nil, "keeper"); err != nil {
			t.Fatal(err)
		}
	}
	r.syncCopy(t)
	if p, err := r.d.personOf(logCtx(), "office@example.org"); !errors.Is(err, api.ErrAmbiguous) {
		t.Errorf("%+v, %v", p, err)
	}
}

// TestStage38f_NoCopyWithoutTheDirectory: while the own directory cannot be
// read nobody knows what it keeps of the person, so no copy says that it
// keeps nothing.
func TestStage38f_NoCopyWithoutTheDirectory(t *testing.T) {
	v := &vaultState{dir: directory.New(nil, directory.Options{})}
	d := &daemon{cfg: config.Default(), state: &runtimeState{vault: v}}
	key := identity.UUIDKey("6f1f5a0e-0000-4000-8000-000000000001")
	if _, err := d.copyData(logCtx(), v, &privacy.Request{Key: key, Account: "ann", Type: privacy.ReqCopy}); !errors.Is(err, api.ErrUnavailable) {
		t.Errorf("the data of the copy: %v", err)
	}
	if p, err := d.personOf(logCtx(), "ann"); !errors.Is(err, api.ErrUnavailable) {
		t.Errorf("the person of a letter: %+v, %v", p, err)
	}
}

// TestStage38f_LetterOfAPersonWhoLeft: in server.mode = vault a person who
// left the directory writes a letter while the store keeps the records. The
// copy holds the names the store keeps.
func TestStage38f_LetterOfAPersonWhoLeft(t *testing.T) {
	r, c := startLocal(t, "\n[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n", "")
	waitFor(t, func() bool { return copySynced(c, "plain") })
	alice, err := r.d.personOf(logCtx(), "alice.adams")
	if err != nil {
		t.Fatal(err)
	}
	r.setOwnPassword(t, "alice.adams", aliceOwn)
	// The entry is no user any more: neither a copy nor a lookup finds it.
	const dn = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
	r.setDirAttr(t, dn, "objectCategory", "CN=Contact,CN=Schema,CN=Configuration,DC=test,DC=aldap")
	r.syncCopy(t)
	r.syncProfile(t, "plain")
	eventually(t, "the record of lost access", func() bool { _, ok, err := r.d.state.vault.lostNamed("alice.adams"); return ok && err == nil })
	r.setDirAttr(t, dn, "sAMAccountName", "gone-1")
	r.setDirAttr(t, dn, "userPrincipalName", "gone-1@test.aldap")
	doc := formedCopy(t, r, "alice.adams")
	for _, want := range []string{"alice.adams", dn, "No access"} {
		if !strings.Contains(doc, want) {
			t.Errorf("the copy lacks %q", want)
		}
	}
	l, err := c.DataRequests(logCtx(), api.RequestsClosed)
	if err != nil || len(l.Items) != 1 || l.Items[0].Account != "alice.adams" {
		t.Fatalf("the list of requests: %+v, %v", l, err)
	}
	if q, err := r.d.state.vault.priv.Request(l.Items[0].ID); err != nil || q.Key != alice.key {
		t.Errorf("the key of the request %q, want %q, %v", q.Key, alice.key, err)
	}
	if _, err := c.RegisterRequest(logCtx(), api.DataRequestNew{Account: "nobody.here", Type: privacy.ReqCopy, Note: "A letter."}, "keeper"); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("a letter of nobody: %v", err)
	}
}
