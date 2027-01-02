package main

// Whose the records of the logs are: former logins, the emergency
// administrator, the people of a diagnostic file and of a list of requests.
// The people are made up.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/webapi"
)

// keysOf are the record keys of the sign-ins that name account.
func keysOf(t *testing.T, v *vaultState, account string) []string {
	t.Helper()
	var out []string
	for line := range strings.Lines(signinRecords(t, v)) {
		var r struct {
			Event   string `json:"event"`
			Account string `json:"account"`
			Key     string `json:"account_key"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if r.Account == account && signin.ResultOf(r.Event) != "" {
			out = append(out, r.Key)
		}
	}
	return out
}

// withoutKey is a refused sign-in under name as a version before 0.105.0
// wrote it: of no account.
func withoutKey(name string) events.Event {
	return events.Event{Event: events.BindFail, Level: events.LevelMedium, Profile: "app", ClientIP: "192.0.2.88", Account: name, Reason: "invalid_credentials"}
}

// TestStage38d_FormerLogin (N42): a sign-in under a former login, in any
// form of a bind name, is of the person who had it; the copy of data shows
// it and the names, and anonymising leaves nothing of them.
func TestStage38d_FormerLogin(t *testing.T) {
	r, clk, us := privacyApp(t, "jdoe")
	v := r.d.state.vault
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "jdoe", pw)
	r.syncCopy(t)
	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{UID: sptr("jroe"), CN: sptr("Jane Roe")}, "admin"); err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	for _, name := range []string{"jdoe", `ORG\JDoe`} {
		if err := r.userBind(t, name, pw); err == nil {
			t.Fatalf("a former login signs in: %s", name)
		}
	}
	r.d.state.bus.Emit(withoutKey("jdoe"))
	kept(t, v, `"jdoe"`, `JDoe`, "192.0.2.88")
	key := identity.UUIDKey(us[0].ID)
	if got := keysOf(t, v, "jdoe"); len(got) != 2 || !slices.Contains(got, key) || !slices.Contains(got, "") {
		t.Errorf("the sign-ins under the former login are of %q, want %q", got, key)
	}
	for _, name := range []string{"jdoe", `ORG\JDoe`, "cn=jdoe," + ownVirtualUsers, "uid=jdoe,ou=people,dc=example,dc=org"} {
		if got := r.d.signinKey("app", name); got != key {
			t.Errorf("%s is of %q, want %q", name, got, key)
		}
	}
	if got := r.d.signinKey("", `ORG\JDoe`); got != key { // typed on a page
		t.Errorf("a former login with a domain is of %q", got)
	}
	if got := r.d.signinKey("app", "nobody"); got != "" {
		t.Errorf("an unknown name is of %q", got)
	}
	rq, err := v.priv.CreateRequest(privacy.NewRequest{Key: key, Account: "jroe", Type: privacy.ReqCopy, Source: privacy.SourcePage})
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.d.copyData(context.Background(), v, &rq)
	if err != nil || len(out.SignIns) == 0 || !slices.Contains(out.Logins, "jdoe") || !slices.Contains(out.Logins, "jroe") {
		t.Errorf("the copy of data: sign-ins %+v, names %q, %v", out.SignIns, out.Logins, err)
	}
	// An open request keeps the person.
	if _, err := v.priv.CloseRequest(rq.ID, privacy.Decision{Outcome: privacy.OutcomeRefused, Answer: "no", By: "keeper"}); err != nil {
		t.Fatal(err)
	}
	if after := anonymised(t, v, clk, us[0].ID); after == "" || strings.Contains(strings.ToLower(after), "jdoe") {
		t.Errorf("the history of an anonymised person:\n%s", after)
	}
	if keys, err := v.st.Keys(store.BucketLogins); err != nil || slices.Contains(keys, key) {
		t.Errorf("the former logins of an anonymised person stay: %v, %v", keys, err)
	}
	if got := r.d.signinKey("app", "jdoe"); got != "" {
		t.Errorf("a login of an anonymised person is of %q", got)
	}
}

// TestStage38d_FormerLoginGivenAgain (N42): once another person has the
// login, a sign-in under it is theirs; anonymising the first person takes
// nothing of the second.
func TestStage38d_FormerLoginGivenAgain(t *testing.T) {
	r, clk, us := privacyApp(t, "jdoe", "john")
	v := r.d.state.vault
	r.setOwnPassword(t, "jdoe", "Correct-Horse-Battery-7")
	r.syncCopy(t)
	for i, uid := range []string{"jroe", "jdoe"} { // John gets the login Jane had
		if _, err := v.dir.UpdateUser(us[i].ID, directory.UserInput{UID: &uid}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	r.syncCopy(t)
	_ = r.userBind(t, "jdoe", "wrong-password-here-1")
	r.d.state.bus.Emit(withoutKey("jdoe"))
	kept(t, v, `"jdoe"`, "192.0.2.88")
	if got := r.d.signinKey("app", "jdoe"); got != identity.UUIDKey(us[1].ID) {
		t.Errorf("a login given to another is of %q", got)
	}
	if after := anonymised(t, v, clk, us[0].ID); strings.Count(after, `"jdoe"`) != 2 {
		t.Errorf("the sign-ins of the other person are gone:\n%s", after)
	}
}

// TestStage38d_FormerLoginOfDirectory (N42): the same with the accounts of
// another directory, over a restart, until the history is switched off.
func TestStage38d_FormerLoginOfDirectory(t *testing.T) {
	r, _ := startLocal(t, "", "")
	const dn = "CN=Alice Adams,OU=Office,DC=test,DC=aldap"
	key := r.ownAccount(t, "alice.adams").Key
	r.setDirAttr(t, dn, "sAMAccountName", "alice.young")
	r.setDirAttr(t, dn, "userPrincipalName", "alice.young@test.aldap")
	r.syncCopy(t)
	check := func(when, want string) {
		t.Helper()
		for _, name := range []string{"alice.adams", "Alice.Adams@test.aldap", `TEST\alice.adams`} {
			if got := r.d.signinKey("app", name); got != want {
				t.Errorf("%s: %s is of %q, want %q", when, name, got, want)
			}
		}
		if got := r.d.signinKey("app", "alice.young"); got != key {
			t.Errorf("%s: the login of now is of %q", when, got)
		}
	}
	check("renamed", key)
	r.d.stop()
	r.d.state.close()
	r = restart(t, r)
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	check("restarted", key)

	// The names of an account that leaves the copies without traces stay for
	// the term of a lost account: whoever gets one of them next is told from it
	// by them (SPEC §50.3). Anonymisation deletes those of one with traces.
	v := r.d.state.vault
	bob := r.ownAccount(t, "bob.brown").Key
	r.setDirAttr(t, "CN=Bob Brown,OU=Office,DC=test,DC=aldap", "userAccountControl", "514")
	r.syncCopy(t)
	left := vaultClock()
	eventually(t, "the account left the copies", func() bool { return strings.Contains(r.logs.String(), "accounts without traces left the copies") })
	if err := v.pruneNames(left.AddDate(0, 0, v.graceDays()-1)); err != nil || !slices.Contains(v.logins.Of(bob), "bob.brown") {
		t.Errorf("the names within the term: %q, %v", v.logins.Of(bob), err)
	}
	if err := v.pruneNames(left.AddDate(0, 0, v.graceDays()+1)); err != nil || len(v.logins.Of(bob)) != 0 {
		t.Errorf("the names past the term: %q, %v", v.logins.Of(bob), err)
	}
	if err := v.forgetLost(key, false); err != nil || len(v.logins.Of(key)) != 0 {
		t.Errorf("the names of an anonymised account: %q, %v", v.logins.Of(key), err)
	}
	check("anonymised", "")
	r.syncCopy(t)

	r.reloadWith(t, func(s string) string { return s + "\n[privacy]\nsignin_history_days = 0\n" })
	v = r.d.state.vault
	if n, err := v.pruneSignins(vaultClock()); err != nil {
		t.Fatalf("%d, %v", n, err)
	}
	// The names of the people of a directory are kept without a history too:
	// whoever gets one of them next is told from them by it (SPEC §50.3).
	if dan := r.ownAccount(t, "dan.davis").Key; !slices.Contains(v.logins.Of(dan), "dan.davis") || len(v.logins.Of(bob)) != 0 {
		t.Errorf("without a history the names are %q of dan.davis and %q of bob.brown", v.logins.Of(dan), v.logins.Of(bob))
	}
	check("without a history", "")
}

// TestStage38d_FormerLoginLater (N42): the names of the own directory are
// noted when the history is switched on, not first with the next change:
// that one may be a rename.
func TestStage38d_FormerLoginLater(t *testing.T) {
	r, _, us := privacyAppWith(t, "signin_history_days = 0\n", "jdoe")
	r.syncCopy(t)
	v, key := r.d.state.vault, identity.UUIDKey(us[0].ID)
	if got := v.logins.Of(key); len(got) != 0 {
		t.Errorf("without a history: %q", got)
	}
	r.reloadWith(t, func(s string) string {
		return strings.Replace(s, "signin_history_days = 0", "signin_history_days = 30", 1)
	})
	if got := v.logins.Of(key); !slices.Contains(got, "jdoe") {
		t.Errorf("the history is on: %q", got)
	}
}

// TestStage38d_FormerLoginUnlocked (N42): a core that starts with a locked
// store knows the former logins once the store is unlocked.
func TestStage38d_FormerLoginUnlocked(t *testing.T) {
	vaultMode(t)
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	r := startDaemonApp(t, k.keyholderTOML(srv, "2s"), "auth = \"local\"\ncache.mode = \"replica\"\n")
	waitFor(t, func() bool { return copySynced(r.controller(), "app") })
	key := r.ownAccount(t, "alice.adams").Key
	// The copy is there before the store opens and the names are noted.
	waitFor(t, func() bool { return slices.Contains(r.d.state.vault.logins.Of(key), "alice.adams") })
	r.setDirAttr(t, "CN=Alice Adams,OU=Office,DC=test,DC=aldap", "sAMAccountName", "alice.young")
	r.syncCopy(t)
	r.d.stop()
	r.d.state.close()

	srv.SetMode(khtest.Refuse)
	r = restart(t, r)
	ctl := r.controller()
	waitFor(t, func() bool { return ctl.StoreStatus().Reason == "keyholder_refused" })
	if got := r.d.signinKey("app", "alice.adams"); got != "" {
		t.Errorf("with a locked store a former login is of %q", got)
	}
	srv.SetMode(khtest.Release)
	if _, err := ctl.StoreUnlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.d.signinKey("app", "alice.adams"); got != key {
		t.Errorf("after the unlock a former login is of %q, want %q", got, key)
	}
}

// TestStage38d_EmergencyIsNobody (N41): the sign-ins of the emergency
// administrator are of no person with the same login: not in the copy of
// data, not in what is found by the person, not in the log of actions.
func TestStage38d_EmergencyIsNobody(t *testing.T) {
	r, _, us := privacyApp(t, "admin")
	v := r.d.state.vault
	r.syncCopy(t)
	key := identity.UUIDKey(us[0].ID)
	data := func() map[string]any { return map[string]any{"app": webapi.AppAdmin, "kind": webapi.KindEmergency} }
	r.d.state.Emit(events.Event{Event: events.WebLoginOK, Level: events.LevelLow, ClientIP: "192.0.2.71", Account: "admin", Data: data()})
	r.d.state.Emit(events.Event{Event: events.WebLoginFail, Level: events.LevelMedium, ClientIP: "192.0.2.72", Account: "admin", Key: events.KeyEmergency, Reason: "invalid_credentials", Data: data()})
	// A record of a former version: under the key of the person.
	if err := v.history.h.Flush(); err != nil {
		t.Fatal(err)
	}
	r.d.state.bus.Emit(events.Event{Event: events.WebLoginOK, Level: events.LevelLow, ClientIP: "192.0.2.73", Account: "admin", Key: key, Data: data()})
	r.d.state.Emit(events.Event{Event: events.WebLoginOK, Level: events.LevelLow, ClientIP: "192.0.2.74", Account: "admin", Key: key, Data: map[string]any{"app": webapi.AppAdmin, "kind": webapi.KindDirectory}})
	kept(t, v, "192.0.2.71", "192.0.2.72", "192.0.2.73", "192.0.2.74")

	rq, err := v.priv.CreateRequest(privacy.NewRequest{Key: key, Account: "admin", Type: privacy.ReqCopy, Source: privacy.SourcePage})
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.d.copyData(context.Background(), v, &rq)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.SignIns) != 1 || out.SignIns[0].Address != "192.0.2.74" {
		t.Errorf("the copy of data: %+v", out.SignIns)
	}
	found, err := r.controller().SignIns(logCtx(), signin.Query{Accounts: []string{"admin"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(found.Records) == 0 {
		t.Error("nothing found by the person")
	}
	for i := range found.Records {
		if ip := found.Records[i].ClientIP; ip != "192.0.2.74" {
			t.Errorf("found by the person: %s", ip)
		}
	}
	// What the emergency administrator did alone is of nobody.
	recs := []events.Record{{Event: events.WebLoginOK, Account: "admin", Key: events.KeyEmergency, Data: data()}, {Event: events.WebLoginOK, Account: "admin", Key: key, Data: data()}}
	if keys, err := r.d.recordKeys(recs); err != nil || len(keys) != 0 {
		t.Errorf("a diagnostic file is of %v, %v", keys, err)
	}
}

// TestStage38d_DiagnosticsPeople (N39): a diagnostic file is written into
// the log for everybody its events are about: for a name of no account
// too, and for a hash of a name.
func TestStage38d_DiagnosticsPeople(t *testing.T) {
	salt := filepath.Join(t.TempDir(), "salt")
	if err := os.WriteFile(salt, []byte("salt of the test, 32 bytes long .."), 0o600); err != nil {
		t.Fatal(err)
	}
	r, _, us := privacyAppWith(t, "\n[events]\nhash_accounts = true\nsalt_file = \""+salt+"\"\n", "ann", "bob")
	v, c := r.d.state.vault, r.controller()
	r.syncCopy(t)
	if err := c.DiagnosticsPeople(logCtx(), []events.Record{
		{Event: events.BindFail, Account: "stranger"},
		{Event: events.BindFail, Account: "ANN"},
	}); err != nil {
		t.Fatal(err)
	}
	name, err := v.logNameKey("stranger")
	if err != nil {
		t.Fatal(err)
	}
	exports := func(key string) int { return len(viewsBy(t, v, key, privacy.ActExport)) }
	if n := exports(name); n != 1 {
		t.Errorf("%d entries for a name of no account", n)
	}
	if n := exports(identity.UUIDKey(us[0].ID)); n != 1 {
		t.Errorf("%d entries for a person by the login", n)
	}
	if n := exports(identity.UUIDKey(us[1].ID)); n != 0 {
		t.Errorf("%d entries for a person of no event", n)
	}
	h, err := r.d.hashedNames(v)
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for hash, key := range h {
		if key != identity.UUIDKey(us[1].ID) {
			continue
		}
		found++
		before := exports(key)
		if err := c.DiagnosticsPeople(logCtx(), []events.Record{{Event: events.BindFail, AccountHash: hash}}); err != nil {
			t.Fatal(err)
		}
		if n := exports(key); n != before+1 {
			t.Errorf("no entry for the hash %s of a name", hash)
		}
	}
	if found == 0 {
		t.Error("no hash of a name")
	}
}

// TestStage38d_RequestList (N40): the list of requests, which is no entry of
// the log, has none of their texts; one request has them and is an entry.
func TestStage38d_RequestList(t *testing.T) {
	r, _, us := privacyApp(t, "ann", "bob")
	v, c := r.d.state.vault, r.controller()
	r.syncCopy(t)
	ids := make([]string, 0, len(us))
	for i, u := range us {
		rq, err := v.priv.CreateRequest(privacy.NewRequest{Key: identity.UUIDKey(u.ID), Account: u.UID, Type: privacy.ReqRectify, Source: privacy.SourceLetter, Comment: fmt.Sprintf("comment-%d", i), Note: fmt.Sprintf("note-%d", i), Received: "2026-01-10", By: "keeper"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, rq.ID)
	}
	if _, err := c.CloseRequest(logCtx(), ids[1], api.DataRequestClose{Outcome: privacy.OutcomeRefused, Answer: "answer-1"}, "keeper"); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{api.RequestsOpen, api.RequestsClosed} {
		list, err := c.DataRequests(logCtx(), state)
		if err != nil || len(list.Items) != 1 {
			t.Fatalf("%s: %+v, %v", state, list, err)
		}
		raw, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range []string{"comment-", "note-", "answer-"} {
			if strings.Contains(string(raw), s) {
				t.Errorf("%s: %q in the list: %s", state, s, raw)
			}
		}
	}
	key := identity.UUIDKey(us[1].ID)
	before := len(viewsBy(t, v, key, privacy.ActView))
	one, err := c.DataRequest(logCtx(), ids[1])
	if err != nil || one.Comment != "comment-1" || one.Note != "note-1" || one.Answer != "answer-1" {
		t.Errorf("one request: %+v, %v", one, err)
	}
	if n := len(viewsBy(t, v, key, privacy.ActView)); n != before+1 {
		t.Errorf("a request read is no entry of the log: %d, then %d", before, n)
	}
}
