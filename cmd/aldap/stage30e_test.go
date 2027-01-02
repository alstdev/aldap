package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/browsers"
	"aldap/internal/changes"
	"aldap/internal/directory"
	"aldap/internal/identity"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
	"aldap/internal/useragent"
)

// hasDeleted reports whether the output holds an event of a deletion
// (data_deleted, or data_anonymised for privacy.AnonymisedAccount) of the
// kind and the rule.
func hasDeleted(logs, kind, rule string) bool {
	event := "data_deleted"
	if kind == privacy.AnonymisedAccount {
		event = "data_anonymised"
	}
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, `"event":"`+event+`"`) {
			continue
		}
		var ev struct {
			Event string         `json:"event"`
			Data  map[string]any `json:"data"`
		}
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Event == event && ev.Data["kind"] == kind && ev.Data["rule"] == rule {
			return true
		}
	}
	return false
}

// plannedOf returns the next step of an account key, if one is planned.
func plannedOf(t *testing.T, v *vaultState, key string) (privacy.Planned, bool) {
	t.Helper()
	view, err := v.priv.Planned()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range view.Items {
		if s.ID == key {
			return s, true
		}
	}
	return privacy.Planned{}, false
}

// untilPass moves the clock days ahead and past the next pass of
// deletion.
func untilPass(p *ownPanel, days int) {
	p.clk.add(time.Duration(days) * 24 * time.Hour)
	next := privacy.NextPass(p.clk.now())
	p.clk.add(next.Sub(p.clk.now()) + time.Minute)
}

// sameFiles reports whether the files of the store are the ones of
// before.
func sameFiles(t *testing.T, dir string, before map[string]os.FileInfo) bool {
	t.Helper()
	for name, fi := range before {
		now, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !os.SameFile(fi, now) {
			return false
		}
	}
	return true
}

// storeFiles returns the files of the store as they are now.
func storeFiles(t *testing.T, dir string) map[string]os.FileInfo {
	t.Helper()
	out := map[string]os.FileInfo{}
	for _, name := range []string{store.VaultFile, store.DirectoryFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		out[name] = fi
	}
	return out
}

// TestStage30e_Standalone is TESTING 143, 145–148 and 235–237 on a real
// core: a disabled user keeps the secrets during the grace period and
// gets everything back when enabled; after it the secrets go; after the
// term the record is anonymised with its entryUUID and numbers kept and
// the login replaced in the history; a user and a group marked for
// deletion go after the grace period; a pass over mass_guard accounts
// waits for the confirmation in the console, where a step can be
// postponed; the files of the store are written anew after a deletion;
// the log, the closed requests and the history go at the end of the next
// year; every deletion has its event.
func TestStage30e_Standalone(t *testing.T) {
	p := startOwnPanelWith(t, `
[privacy]
controller_name = "Example Org"
controller_address = "1 Example Street, Kyiv"
contact = "privacy@example.org"
grace_days = 7
anonymise_after_days = 90
mass_guard = 2
`)
	ctx := context.Background()
	v := p.r.d.state.vault
	d := v.dir
	str := func(s string) *string { return &s }
	yes, no := true, false
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	var people, groups string
	for _, o := range ous {
		switch {
		case strings.HasPrefix(o.DN, "ou=people,"):
			people = o.ID
		case strings.HasPrefix(o.DN, "ou=groups,"):
			groups = o.ID
		}
	}
	mk := func(uid, cn string) directory.User {
		u, err := d.CreateUser(directory.UserInput{UID: str(uid), SN: str(cn), CN: str(cn), Parent: str(people)}, tRescueUser)
		if err != nil {
			t.Fatalf("user %s: %v", uid, err)
		}
		return u
	}
	koval, bondar, kravets := mk("o.koval", "Olena Koval"), mk("i.bondar", "Iryna Bondar"), mk("a.kravets", "Andrii Kravets")
	many := []directory.User{mk("m.one", "Maria One"), mk("m.two", "Maria Two"), mk("m.three", "Maria Three")}
	team, err := d.CreateGroup(directory.GroupInput{CN: str("team"), Parent: str(groups), Members: &[]string{bondar.ID}}, tRescueUser)
	if err != nil {
		t.Fatal(err)
	}
	p.r.setOwnPassword(t, "o.koval", kovalOwn)
	// i.bondar signs in to the user page from one browser and never again:
	// a pass removes it after its term (SPEC §39.2).
	if until, err := v.browsers.Learn(browsers.PlacePortal, browsers.Account{Key: identity.UUIDKey(bondar.ID), Name: "i.bondar"},
		browsers.Seen{ID: "example", Key: []byte("example"), Agent: useragent.Parse("Mozilla/5.0")}); err != nil || until.IsZero() {
		t.Fatalf("the browser was not recorded: %v %v", until, err)
	}
	// o.koval is the author of a change of i.bondar.
	if _, err := d.UpdateUser(bondar.ID, directory.UserInput{Title: str("Engineer")}, "o.koval"); err != nil {
		t.Fatal(err)
	}
	key := identity.UUIDKey(koval.ID)
	hasSecrets := func() bool {
		t.Helper()
		ok, err := v.pw.HasSecrets(key)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	disable := func(id string, off *bool) {
		t.Helper()
		if _, err := d.UpdateUser(id, directory.UserInput{Disabled: off}, tRescueUser); err != nil {
			t.Fatal(err)
		}
	}
	if !hasSecrets() {
		t.Fatal("no own password before")
	}

	// TESTING 143: during the grace period the secrets stay, and enabling
	// the user again gives everything back.
	disable(koval.ID, &yes)
	v.plannedTick(ctx)
	untilPass(p, 3)
	v.plannedTick(ctx)
	if s, ok := plannedOf(t, v, key); !ok || s.Step != privacy.StepSecrets || s.Days != 7 || s.Rule != privacy.RuleGrace {
		t.Fatalf("planned after disabling: %+v %v", s, ok)
	}
	if !hasSecrets() {
		t.Fatal("the secrets went during the grace period")
	}
	disable(koval.ID, &no)
	v.plannedTick(ctx)
	if _, ok := plannedOf(t, v, key); ok || !hasSecrets() {
		t.Fatalf("enabled: planned %v, secrets %v", ok, hasSecrets())
	}

	// The grace period passes: the secrets go, and a user and a group
	// marked for deletion meanwhile go with them.
	disable(koval.ID, &yes)
	if _, err := d.DeleteUser(kravets.ID, nil, tRescueUser); err != nil {
		t.Fatal(err)
	}
	if _, err := d.DeleteGroup(team.ID, nil, tRescueUser); err != nil {
		t.Fatal(err)
	}
	v.plannedTick(ctx)
	dir := p.r.d.cfg.Store.Dir
	before := storeFiles(t, dir)
	untilPass(p, 7)
	v.plannedTick(ctx)
	if hasSecrets() {
		t.Fatal("the secrets after the grace period")
	}
	if _, err := d.User(koval.ID); err != nil {
		t.Fatalf("the record went with the secrets: %v", err)
	}
	if _, err := d.User(kravets.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("the marked user after the grace period: %v", err)
	}
	if _, err := d.Group(team.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("the marked group after the grace period: %v", err)
	}
	// TESTING 235: the files are written anew; no copy is left.
	if sameFiles(t, dir, before) {
		t.Error("the files of the store were not written anew after the deletion")
	}
	for _, name := range []string{store.VaultFile, store.DirectoryFile} {
		matches, err := filepath.Glob(filepath.Join(dir, name+"*"))
		if err != nil || len(matches) != 1 {
			t.Errorf("files of %s: %v %v", name, matches, err)
		}
	}
	entries := entriesOf(t, p.r, key)
	if n := countDeletion(entries, privacy.DeleteSecrets); n != 1 {
		t.Errorf("the deletion of the secrets in the log: %d\n%+v", n, entries)
	}

	// TESTING 147, 146: three users marked at once wait for the
	// confirmation; one is postponed in the console, the others run with
	// a 2FA code.
	for _, u := range many {
		if _, err := d.DeleteUser(u.ID, nil, tRescueUser); err != nil {
			t.Fatal(err)
		}
	}
	v.plannedTick(ctx)
	untilPass(p, 7)
	v.plannedTick(ctx)
	for _, u := range many {
		if _, err := d.User(u.ID); err != nil {
			t.Fatalf("a held user went: %v", err)
		}
	}
	signIn := func() {
		p.do(http.MethodGet, "/sign-in?account=emergency", nil)
		p.must("sign-in", p.do(http.MethodPost, "/sign-in", url.Values{"csrf": {p.cookies["__Host-aldap-admin-form"]}, "account": {"emergency"}, "key": {consoleKey.text},
			"username": {tRescueUser}, "password": {tRescuePass}, "otp": {p.code()}}), http.StatusSeeOther)
	}
	signIn()
	list := p.must("planned", p.do(http.MethodGet, "/privacy/planned", nil), http.StatusOK)
	for _, want := range []string{"Deletion held: 3 accounts", "Check the list", "Maria Three", "Anonymise the record", "Held until confirmed"} {
		if !strings.Contains(list.body, want) {
			t.Fatalf("the list lacks %q:\n%s", want, list.body)
		}
	}
	three := identity.UUIDKey(many[2].ID)
	form := p.must("form", p.do(http.MethodGet, "/privacy/planned?postpone="+url.QueryEscape(three), nil), http.StatusOK)
	if !strings.Contains(form.body, "Postpone: Maria Three") {
		t.Fatalf("no form:\n%s", form.body)
	}
	p.must("no reason", p.post("/privacy/planned/postpone", url.Values{"id": {three}, "days": {"5"}, "reason": {""}}), http.StatusUnprocessableEntity)
	p.must("over the bound", p.post("/privacy/planned/postpone", url.Values{"id": {three}, "days": {"31"}, "reason": {"Audit"}}), http.StatusUnprocessableEntity)
	put := p.must("postpone", p.post("/privacy/planned/postpone", url.Values{"id": {three}, "days": {"5"}, "reason": {"Audit of the archive"}}), http.StatusSeeOther)
	if !strings.Contains(put.location, "notice=postponed") {
		t.Fatalf("postpone: %q", put.location)
	}
	held := p.must("held", p.do(http.MethodGet, "/privacy/planned/held", nil), http.StatusOK)
	if !strings.Contains(held.body, "Deletion held: 2 accounts") || strings.Contains(held.body, "Maria Three") {
		t.Fatalf("the held list after the postponement:\n%s", held.body)
	}
	token := formOf(t, held.body, "/privacy/planned/held/confirm").Get("token")
	p.must("wrong code", p.post("/privacy/planned/held/confirm", url.Values{"token": {token}, "code": {"000000"}}), http.StatusForbidden)
	done := p.must("confirm", p.post("/privacy/planned/held/confirm", url.Values{"token": {token}, "code": {p.code()}}), http.StatusSeeOther)
	if !strings.Contains(done.location, "notice=deletion-done") {
		t.Fatalf("confirm: %q", done.location)
	}
	for i, u := range many {
		_, err := d.User(u.ID)
		if gone := errors.Is(err, directory.ErrNotFound); gone != (i < 2) {
			t.Errorf("%s after the confirmation: %v", u.UID, err)
		}
	}
	if again := p.post("/privacy/planned/held/confirm", url.Values{"token": {token}, "code": {p.code()}}); !strings.Contains(again.location, "notice=changed") {
		t.Errorf("second confirmation: %d %q", again.status, again.location)
	}

	// TESTING 145: after the term the record is anonymised: the entryUUID
	// and the numbers stay, the login is free, the history names the
	// entryUUID.
	untilPass(p, 70)
	v.plannedTick(ctx)
	if s, ok := plannedOf(t, v, key); !ok || s.Step != privacy.StepAnonymise || s.Days != 90 || s.Rule != privacy.RuleAnonymise {
		t.Fatalf("planned before the term: %+v %v", s, ok)
	}
	untilPass(p, 10)
	v.plannedTick(ctx)
	if _, err := d.User(koval.ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("the user after the term: %v", err)
	}
	if _, err := d.User(many[2].ID); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("the postponed user after its term: %v", err)
	}
	if _, ok := plannedOf(t, v, key); ok {
		t.Error("a step is still planned for the anonymised user")
	}
	tombs, err := d.Tombstones()
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, tb := range tombs {
		ids[tb.ID] = true
	}
	for _, id := range []string{koval.ID, kravets.ID, many[0].ID, many[1].ID, many[2].ID, team.ID} {
		if !ids[id] {
			t.Errorf("no tombstone of %s: %+v", id, tombs)
		}
	}
	hist, err := d.History(bondar.ID)
	if err != nil {
		t.Fatal(err)
	}
	authors := map[string]bool{}
	for _, c := range hist {
		authors[c.By] = true
	}
	if authors["o.koval"] || !authors[koval.ID] {
		t.Errorf("authors of the history of i.bondar: %v", authors)
	}
	if _, err := d.CreateUser(directory.UserInput{UID: str("o.koval"), SN: str("Koval"), Parent: str(people), UIDNumber: &koval.UIDNumber}, tRescueUser); err == nil {
		t.Error("the number of the anonymised user was given again")
	}
	if again := mk("o.koval", "Oleh Koval"); again.ID == koval.ID {
		t.Error("the entryUUID of the anonymised user was given again")
	}
	// The log of the person is kept until its own term (SPEC §27.5).
	kept, err := v.plog.Entries(key)
	if err != nil {
		t.Fatal(err)
	}
	if n := countDeletion(kept, privacy.DeleteAnonymise); n != 1 {
		t.Errorf("the anonymisation in the log: %d", n)
	}

	// TESTING 236: the records of the first year go on 1 January of the
	// year after next. The first year is that of the earliest entry: the
	// clock of the test starts now, and near the end of a year the first
	// entry is written in the next one.
	if len(kept) == 0 {
		t.Fatal("the log of the person is empty before its term")
	}
	first := kept[0].Time.In(time.Local).Year()
	for _, e := range kept {
		first = min(first, e.Time.In(time.Local).Year())
	}
	cut := time.Date(first+2, 1, 1, privacy.PassHour, 0, 0, 0, time.Local)
	// The sign-ins to the console are in the history (SPEC §38.5): the
	// pass after its term deletes them with an event of their own. The
	// bus stamps a record with the real time and the passes above run on
	// the clock of the test, so one of them may have deleted the first
	// sign-in already: the console is signed in to once more.
	signIn()
	waitFor(t, func() bool {
		if err := v.history.h.Flush(); err != nil {
			return false
		}
		recs, err := v.history.h.Find(signin.Query{Limit: 10})
		return err == nil && len(recs) > 0
	})
	// So is the log of values (SPEC §42.3).
	v.logValues(tRescueUser, "", []changes.Change{valueChange("server.log_level", `"info"`, `"debug"`, changes.OriginConsole)})
	p.clk.add(cut.Sub(p.clk.now()) + time.Minute)
	v.plannedTick(ctx)
	kept, err = v.plog.Entries(key)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range kept {
		if e.Time.In(time.Local).Year() <= first {
			t.Errorf("an entry of the log of %d after the term: %+v", first, e)
		}
	}
	if hist, err := d.History(bondar.ID); err != nil || len(hist) != 0 {
		t.Errorf("history of %d after the term: %+v %v", first, hist, err)
	}

	p.r.d.state.bus.Flush()
	logs := p.r.logs.String()
	// TESTING 148: every task of the pass and every step has its event.
	for _, kr := range [][2]string{
		{privacy.DeletedSecrets, privacy.RuleGrace},
		{privacy.AnonymisedAccount, privacy.RuleGrace},
		{privacy.AnonymisedAccount, privacy.RuleAnonymise},
		{privacy.DeletedLog, privacy.RuleRetention},
	} {
		if !hasDeleted(logs, kr[0], kr[1]) {
			t.Errorf("no event of %s by %s", kr[0], kr[1])
		}
	}
	for _, task := range deletionTasks {
		if !hasDeleted(logs, task.kind, task.rule) {
			t.Errorf("the task %s by %s ran without an event", task.kind, task.rule)
		}
	}
	for _, want := range []string{`"event":"deletion_held"`, `"event":"deletion_postponed"`, `"action":"deletion_postpone"`, `"action":"deletion_confirm"`} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %s", want)
		}
	}
	if validateEvents(t, logs) == 0 {
		t.Error("no events in the output")
	}
	for _, s := range []string{kovalOwn, tRescuePass, "Audit of the archive"} {
		if strings.Contains(logs, s) {
			t.Errorf("the logs hold %q", s)
		}
	}
}

// countDeletion counts the entries of a step of the planned deletion.
func countDeletion(entries []privacy.LogEntry, what string) int {
	n := 0
	for _, e := range entries {
		if e.Action == privacy.ActDelete && len(e.What) == 1 && e.What[0] == what && e.By == "" {
			n++
		}
	}
	return n
}

// TestStage30e_Vault is TESTING 144: in vault the count starts when the
// account is disabled in the directory, when its term ends and when it
// leaves the selections of every profile; a lockout in the directory and
// a block here do not start it; nothing is decided while a copy is not
// current.
func TestStage30e_Vault(t *testing.T) {
	r, ctl := startLocal(t, "\n[profile.plain.cache]\nmode = \"replica\"\nsync_interval = \"1h\"\n", "")
	waitFor(t, func() bool { return copySynced(ctl, "plain") })
	ctx := context.Background()
	for _, name := range []string{"alice.adams", "bob.brown", "dan.davis", "kate.king", "olga.owens"} {
		r.setOwnPassword(t, name, aliceOwn)
	}
	if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: "kate.king", Reason: "test"}, "test", api.BlockSourceAPI, "admin"); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for _, ca := range r.d.copyAccounts() {
		keys[ca.acct.Name()] = ca.acct.Key()
	}
	lost := func(now time.Time) map[string]privacy.Lost {
		t.Helper()
		list, ok := ctl.lostAccounts(now)
		if !ok {
			t.Fatal("the copies cannot tell")
		}
		names := map[string]string{}
		for name, k := range keys {
			names[k] = name
		}
		out := map[string]privacy.Lost{}
		for _, l := range list {
			name, ok := names[l.Key]
			if !ok {
				t.Fatalf("an unknown account: %+v", l)
			}
			out[name] = l
		}
		return out
	}
	// Every account has access: nobody lost it; the names are kept for
	// an account that leaves the copies later.
	if got := lost(time.Now()); len(got) != 0 {
		t.Fatalf("lost before: %+v", got)
	}
	// A complete check while everyone has access: a loss found later
	// starts no earlier than it.
	checked := time.Now()
	r.d.state.vault.plannedTick(ctx)
	office := func(cn string) string { return "CN=" + cn + ",OU=Office,DC=test,DC=aldap" }
	r.setDirAttr(t, office("Alice Adams"), "lockoutTime", "134000000000000000")
	r.setDirAttr(t, office("Bob Brown"), "accountExpires", "130000000000000000") // 2012
	r.setDirAttr(t, office("Dan Davis"), "userAccountControl", "514")
	r.setDirAttr(t, "CN=Olga Owens,OU=Branch,DC=test,DC=aldap", "objectCategory", "CN=Contact,CN=Schema,CN=Configuration,DC=test,DC=aldap")
	r.syncCopy(t)
	r.syncProfile(t, "plain")
	now := time.Now()
	got := lost(now)
	for _, name := range []string{"alice.adams", "kate.king"} {
		if _, ok := got[name]; ok {
			t.Errorf("%s lost access: %+v", name, got[name])
		}
	}
	for _, name := range []string{"bob.brown", "dan.davis", "olga.owens"} {
		l, ok := got[name]
		if !ok || l.Cause != privacy.CauseAccess || !l.Secrets {
			t.Errorf("%s: %+v %v", name, l, ok)
		}
	}
	if s := got["bob.brown"].Since; s.IsZero() || s.Year() != 2012 {
		t.Errorf("the count of an expired account starts at its end: %v", s)
	}
	if !got["dan.davis"].Since.IsZero() || !got["olga.owens"].Since.IsZero() {
		t.Error("the count of a disabled account or one out of the copies starts at the first pass that sees it")
	}
	// A copy older than a day: nothing is decided.
	if _, ok := ctl.lostAccounts(now.Add(25 * time.Hour)); ok {
		t.Error("decided on a copy older than a day")
	}
	// The core tracks them. An end of term set in the past does not
	// shorten the grace period: the count starts at the previous check,
	// and the pass keeps the secrets.
	v := r.d.state.vault
	v.passMu.Lock()
	v.passAt = time.Time{}
	v.passMu.Unlock()
	v.plannedTick(ctx)
	view, err := v.priv.Planned()
	if err != nil {
		t.Fatal(err)
	}
	if len(view.Items) != 0 || view.Held != nil {
		t.Errorf("a step is due on the day the loss was found: %+v", view)
	}
	planned, err := v.st.Keys(store.BucketPlannedDeletion)
	if err != nil {
		t.Fatal(err)
	}
	tracked := map[string]bool{}
	for _, k := range planned {
		tracked[k] = true
	}
	for name, want := range map[string]bool{"alice.adams": false, "kate.king": false, "bob.brown": true, "dan.davis": true, "olga.owens": true} {
		if tracked[keys[name]] != want {
			t.Errorf("%s tracked = %v", name, !want)
		}
	}
	got = lost(time.Now())
	for _, name := range []string{"bob.brown", "dan.davis", "olga.owens"} {
		if !got[name].Secrets {
			t.Errorf("the secrets of %s were deleted before the grace period", name)
		}
	}
	type record struct {
		Account string    `json:"account"`
		Since   time.Time `json:"since"`
	}
	recOf := func(name string) record {
		t.Helper()
		raw, err := v.st.Get(store.BucketPlannedDeletion, keys[name])
		if err != nil {
			t.Fatal(err)
		}
		var rec record
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		return rec
	}
	if rec := recOf("bob.brown"); rec.Since.Before(checked) || rec.Since.After(time.Now()) {
		t.Errorf("the count of the expired account starts at %v (check at %v)", rec.Since, checked)
	}
	// The name of an account that left the copies comes from the check
	// before and stays with the record.
	for _, name := range []string{"dan.davis", "olga.owens"} {
		if rec := recOf(name); rec.Account != name {
			t.Errorf("the record of %s: %+v", name, rec)
		}
	}
}
