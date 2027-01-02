package main

// Personal data in the store: the sign-in history, the pass of deletion and
// the copies of the store. The people are made up.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/privacy"
	"aldap/internal/ratelimit"
	"aldap/internal/store"
)

const privacyExtra = `
[privacy]
controller_name = "Example Org"
controller_address = "1 Example Street, Kyiv"
contact = "privacy@example.org"
grace_days = 7
anonymise_after_days = 90
mass_guard = 2
`

// privacyClock puts the clock of the store under the test.
func privacyClock(t *testing.T) *webClock {
	t.Helper()
	clk := &webClock{t: time.Now().UTC().Truncate(time.Second)}
	orig := vaultClock
	vaultClock = clk.now
	t.Cleanup(func() { vaultClock = orig })
	return clk
}

func ownUnits(t *testing.T, d *directory.Directory) (people, groups string) {
	t.Helper()
	ous, err := d.OUs()
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range ous {
		switch o.Name {
		case "people":
			people = o.ID
		case "groups":
			groups = o.ID
		}
	}
	return people, groups
}

func passAfter(clk *webClock, v *vaultState, days int) {
	clk.add(time.Duration(days) * 24 * time.Hour)
	next := privacy.NextPass(clk.now())
	clk.add(next.Sub(clk.now()) + time.Minute)
	v.plannedTick(context.Background())
}

func privacyApp(t *testing.T, uids ...string) (*running, *webClock, []directory.User) {
	t.Helper()
	return privacyAppWith(t, "", uids...)
}

// privacyAppWith is privacyApp with more keys of [privacy].
func privacyAppWith(t *testing.T, keys string, uids ...string) (*running, *webClock, []directory.User) {
	t.Helper()
	clk := privacyClock(t)
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "memberOf", "objectClass"}, privacyExtra+keys)
	d := r.d.state.vault.dir
	people, groups := ownUnits(t, d)
	us := make([]directory.User, 0, len(uids))
	ids := make([]string, 0, len(uids))
	for _, uid := range uids {
		u, err := d.CreateUser(directory.UserInput{UID: &uid, SN: sptr("Example"), CN: sptr("Person " + uid), Parent: sptr(people)}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		us, ids = append(us, u), append(ids, u.ID)
	}
	if _, err := d.CreateGroup(directory.GroupInput{CN: sptr("staff"), Parent: sptr(groups), Members: &ids}, "admin"); err != nil {
		t.Fatal(err)
	}
	return r, clk, us
}

// kept waits until the records of the history hold every one of want.
func kept(t *testing.T, v *vaultState, want ...string) {
	t.Helper()
	waitFor(t, func() bool {
		got := signinRecords(t, v)
		return !slices.ContainsFunc(want, func(s string) bool { return !strings.Contains(got, s) })
	})
}

// signinRecords are the raw records of the history in the store.
func signinRecords(t *testing.T, v *vaultState) string {
	t.Helper()
	if err := v.history.h.Flush(); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := v.st.ForEach(store.BucketSigninHistory, func(_ string, raw []byte) error {
		b.Write(raw)
		b.WriteByte('\n')
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// anonymised marks the user id for deletion, runs the pass after the days
// for a mistake and returns the records of the history left.
func anonymised(t *testing.T, v *vaultState, clk *webClock, id string) string {
	t.Helper()
	if _, err := v.dir.DeleteUser(id, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	v.plannedTick(context.Background())
	passAfter(clk, v, 8)
	if _, err := v.dir.User(id); !errors.Is(err, directory.ErrNotFound) {
		t.Fatalf("not anonymised: %v", err)
	}
	return signinRecords(t, v)
}

// TestStage38b_AnonymisedSignins: once an account is anonymised, no record
// of the sign-in history names the person (SPEC §38.5).
func TestStage38b_AnonymisedSignins(t *testing.T) {
	r, clk, us := privacyApp(t, "jdoe")
	v := r.d.state.vault
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "jdoe", pw)
	r.syncCopy(t)
	if err := r.userBind(t, "jdoe", pw); err != nil {
		t.Fatal(err)
	}
	for i := range 6 { // until the account is locked
		_ = r.userBind(t, "jdoe", fmt.Sprintf("wrong-%d-%s", i, pw))
	}
	kept(t, v, `"event":"bind_ok"`, `"event":"bind_fail"`, `"event":"lock"`, `"event":"bind_blocked"`)
	after := anonymised(t, v, clk, us[0].ID)
	if after == "" || strings.Contains(strings.ToLower(after), "jdoe") {
		t.Errorf("the history of an anonymised person:\n%s", after)
	}
}

// TestStage38b_LoginGivenAgain: after a login was given to another person,
// the sign-ins stay those of the person who made them.
func TestStage38b_LoginGivenAgain(t *testing.T) {
	privacyClock(t)
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "memberOf", "objectClass"}, privacyExtra)
	v := r.d.state.vault
	d := v.dir
	people, groups := ownUnits(t, d)
	first, err := d.CreateUser(directory.UserInput{UID: sptr("jdoe"), SN: sptr("Example"), CN: sptr("Jane Example"), Parent: sptr(people)}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	m := []string{first.ID}
	g, err := d.CreateGroup(directory.GroupInput{CN: sptr("staff"), Parent: sptr(groups), Members: &m}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "jdoe", pw)
	r.syncCopy(t)
	if err := r.userBind(t, "jdoe", pw); err != nil {
		t.Fatal(err)
	}
	kept(t, v, `"account":"jdoe"`)
	// Jane gets another login; a new person, John, gets the former one.
	if _, err := d.UpdateUser(first.ID, directory.UserInput{UID: sptr("jroe"), CN: sptr("Jane Roe")}, "admin"); err != nil {
		t.Fatal(err)
	}
	second, err := d.CreateUser(directory.UserInput{UID: sptr("jdoe"), SN: sptr("Doe"), CN: sptr("John Doe"), Parent: sptr(people)}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateGroup(g.ID, directory.GroupInput{AddMembers: []string{second.ID}}, "admin"); err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	copyOf := func(key string) privacy.CopyData {
		t.Helper()
		rq, err := v.priv.CreateRequest(privacy.NewRequest{Key: key, Account: "x", Type: privacy.ReqCopy, Source: privacy.SourcePage})
		if err != nil {
			t.Fatal(err)
		}
		out, err := r.d.copyData(context.Background(), v, &rq)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	john, jane := copyOf(identity.UUIDKey(second.ID)), copyOf(identity.UUIDKey(first.ID))
	if len(john.SignIns) != 0 || len(jane.SignIns) != 1 {
		t.Errorf("sign-ins in the copies of data: John %+v, Jane %+v; want none and one", john.SignIns, jane.SignIns)
	}
}

// TestStage38b_HeldAccessBack: a person who got the access back while the
// deletion was held keeps everything when an administrator confirms the
// rest (SPEC §27.5).
func TestStage38b_HeldAccessBack(t *testing.T) {
	clk := privacyClock(t)
	r := startOwnAppWith(t, []string{"uid", "cn", "mail", "memberOf", "objectClass"}, privacyExtra)
	v := r.d.state.vault
	d := v.dir
	people, _ := ownUnits(t, d)
	us := make([]directory.User, 0, 3)
	for i := range 3 {
		uid := fmt.Sprintf("p%d.example", i)
		u, err := d.CreateUser(directory.UserInput{UID: &uid, SN: sptr("Example"), Parent: sptr(people)}, "admin")
		if err != nil {
			t.Fatal(err)
		}
		r.setOwnPassword(t, uid, fmt.Sprintf("Correct-Horse-Battery-%d", i))
		us = append(us, u)
	}
	yes, no := true, false
	for i, u := range us { // two disabled, one marked for deletion
		var err error
		if i == 0 {
			_, err = d.DeleteUser(u.ID, nil, "admin")
		} else {
			_, err = d.UpdateUser(u.ID, directory.UserInput{Disabled: &yes}, "admin")
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	v.plannedTick(context.Background())
	passAfter(clk, v, 8)
	view, err := v.priv.Planned()
	if err != nil || view.Held == nil || view.Held.Count != 3 {
		t.Fatalf("held: %+v %v", view.Held, err)
	}
	// Two people are there by mistake: an administrator gives them back
	// and confirms the rest.
	if _, err := d.RestoreUser(us[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.UpdateUser(us[1].ID, directory.UserInput{Disabled: &no}, "admin"); err != nil {
		t.Fatal(err)
	}
	// While the copies of the directory cannot tell who has access, nothing
	// is confirmed.
	c := r.controller()
	hooks := v.planned.Load()
	v.planned.Store(&plannedHooks{web: hooks.web, lost: func(time.Time) ([]privacy.Lost, bool) { return nil, false }})
	if _, err := c.ConfirmHeldDeletion(context.Background(), view.Held.Token, "admin"); !errors.Is(err, privacy.ErrCopiesStale) {
		t.Errorf("confirmed with copies out of date: %v", err)
	}
	v.planned.Store(hooks)
	if has, err := v.pw.HasSecrets(identity.UUIDKey(us[2].ID)); err != nil || !has {
		t.Errorf("a refused confirmation deleted the password: %v", err)
	}
	if _, err := c.ConfirmHeldDeletion(context.Background(), view.Held.Token, "admin"); err != nil {
		t.Fatal(err)
	}
	for i, u := range us {
		has, err := v.pw.HasSecrets(identity.UUIDKey(u.ID))
		if err != nil || has != (i < 2) {
			t.Errorf("%s: password left %v, %v", u.UID, has, err)
		}
	}
}

// TestStage38b_AnonymisedLock: a lock set by an administrator does not name
// the person after the anonymisation either.
func TestStage38b_AnonymisedLock(t *testing.T) {
	r, clk, us := privacyApp(t, "jdoe")
	v := r.d.state.vault
	r.setOwnPassword(t, "jdoe", "Correct-Horse-Battery-7")
	r.syncCopy(t)
	if !r.d.state.limiter.Lock(ratelimit.TargetAccount, "jdoe", clk.now().Add(time.Hour), ratelimit.SourceAPI, "", false) {
		t.Fatal("not locked")
	}
	kept(t, v, `"event":"lock"`, "jdoe")
	if after := anonymised(t, v, clk, us[0].ID); after == "" || strings.Contains(after, "jdoe") {
		t.Errorf("the lock of an anonymised person:\n%s", after)
	}
}

// TestStage38b_OtherPersonsCopy: a request and a copy of data open only for
// the person they are of, and a copy only once.
func TestStage38b_OtherPersonsCopy(t *testing.T) {
	r, _, us := privacyApp(t, "ann", "ben")
	v := r.d.state.vault
	const pw1, pw2 = "Correct-Horse-Battery-7", "Correct-Horse-Battery-8"
	r.setOwnPassword(t, "ann", pw1)
	r.setOwnPassword(t, "ben", pw2)
	r.syncCopy(t)
	ann, ben := identity.UUIDKey(us[0].ID), identity.UUIDKey(us[1].ID)
	rq, err := v.priv.CreateRequest(privacy.NewRequest{Key: ann, Account: "ann", Type: privacy.ReqCopy, Source: privacy.SourcePage})
	if err != nil {
		t.Fatal(err)
	}
	c, ctx := r.controller(), context.Background()
	if _, err := c.FormCopy(ctx, rq.ID, "en", "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.PortalRequest(ctx, ben, rq.ID); err == nil {
		t.Error("ben reads the request of ann")
	}
	if b, err := c.PortalCopy(ctx, ben, rq.ID, pw2, ""); err == nil {
		t.Errorf("ben takes the copy of ann: %d bytes", len(b))
	}
	if b, err := c.PortalCopy(ctx, ann, rq.ID, pw1, ""); err != nil || !bytes.Contains(b, []byte("ann")) {
		t.Errorf("ann: %v", err)
	}
	if _, err := c.PortalCopy(ctx, ann, rq.ID, pw1, ""); err == nil {
		t.Error("a second download")
	}
	n := 0
	_ = v.st.ForEach(store.BucketDataCopies, func(string, []byte) error { n++; return nil })
	if n != 0 {
		t.Errorf("%d copies left in the store", n)
	}
}

// TestStage38b_BackupDownloaded: a copy of the store taken through the API
// is an event with who took it, from where, how much and whether whole.
func TestStage38b_BackupDownloaded(t *testing.T) {
	r, _, _ := privacyApp(t, "ann")
	c := r.controller()
	ctx := privacy.WithActor(context.Background(), privacy.Actor{By: "ops", Role: privacy.RoleAPI, IP: "192.0.2.7"})
	var b bytes.Buffer
	if err := c.StoreBackup(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if err := c.StoreBackup(context.Background(), &shortWriter{left: 1000}); err == nil {
		t.Fatal("a copy that broke off reports no error")
	}
	if err := c.StoreBackup(ctx, &shortWriter{}); err == nil {
		t.Fatal("a copy nobody took reports no error")
	}
	r.d.state.bus.Flush()
	var got []string
	r.d.state.bus.Each(0, func(e events.Record) bool {
		if e.Event == events.StoreBackupDownloaded {
			got = append(got, fmt.Sprintf("%s %q %v %v %v", e.Level, e.ClientIP, e.Data["by"], e.Data["bytes"], e.Data["complete"]))
		}
		return true
	})
	want := []string{fmt.Sprintf(`medium "192.0.2.7" ops %d true`, b.Len()), `medium "" local 1000 false`}
	if !slices.Equal(got, want) {
		t.Errorf("events %q, want %q", got, want)
	}
}

// shortWriter takes left bytes and breaks off.
type shortWriter struct{ left int }

func (w *shortWriter) Write(p []byte) (int, error) {
	if len(p) <= w.left {
		w.left -= len(p)
		return len(p), nil
	}
	n := w.left
	w.left = 0
	return n, errors.New("connection closed")
}

// TestStage38b_RenamedThenAnonymised: the anonymisation finds the records
// with a former login too.
func TestStage38b_RenamedThenAnonymised(t *testing.T) {
	r, clk, us := privacyApp(t, "jdoe")
	v := r.d.state.vault
	r.setOwnPassword(t, "jdoe", "Correct-Horse-Battery-7")
	r.syncCopy(t)
	_ = r.userBind(t, "jdoe", "wrong-password-here-1")
	kept(t, v, `"account":"jdoe"`)
	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{UID: sptr("jroe"), CN: sptr("Jane Roe")}, "admin"); err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	if after := anonymised(t, v, clk, us[0].ID); after == "" || strings.Contains(after, "jdoe") || strings.Contains(after, "jroe") {
		t.Errorf("the history of an anonymised person:\n%s", after)
	}
}

// TestStage38b_BackupNamesNobody: a copy of the store holds the data of
// people only encrypted.
func TestStage38b_BackupNamesNobody(t *testing.T) {
	r, _, _ := privacyApp(t, "jdoe")
	v := r.d.state.vault
	r.setOwnPassword(t, "jdoe", "Correct-Horse-Battery-7")
	r.syncCopy(t)
	_ = r.userBind(t, "jdoe", "Correct-Horse-Battery-7")
	_ = r.userBind(t, "jdoe", "wrong-password-here-1")
	kept(t, v, `"event":"bind_ok"`, `"event":"bind_fail"`)
	var b bytes.Buffer
	if err := r.controller().StoreBackup(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	low := bytes.ToLower(b.Bytes())
	for _, s := range []string{"jdoe", "person jdoe", "ou=people", "correct-horse", "$argon2id", "127.0.0.1", "privacy@example.org"} {
		if i := bytes.Index(low, []byte(s)); i >= 0 {
			t.Errorf("%q in the clear: %q", s, low[max(i-20, 0):min(i+40, len(low))])
		}
	}
}
