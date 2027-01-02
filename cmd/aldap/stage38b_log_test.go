package main

// The log of actions with personal data: its seals, its check and what is
// written into it. The people are made up.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/chain"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// logActor is the employee of these tests.
var logActor = privacy.Actor{By: "keeper", Role: "admin"}

func logCtx() context.Context { return privacy.WithActor(context.Background(), logActor) }

// sealedApp is privacyApp with a directory for the seals.
func sealedApp(t *testing.T, uids ...string) (r *running, clk *webClock, us []directory.User, dir string) {
	t.Helper()
	dir = t.TempDir()
	r, clk, us = privacyAppWith(t, fmt.Sprintf("seal_dir = %q\n", dir), uids...)
	return r, clk, us, dir
}

// sealLines are the lines of the file of the seals.
func sealLines(t *testing.T, dir string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, config.SealsFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) == 0 {
		return nil // the first line is on its way
	}
	return strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
}

// settleEvents writes every event so far into the store with its link.
// Otherwise the first pass of a new day writes those that wait, and its
// seal is not one of a quiet hour: with an hour added to the clock, that is
// every run between 23:00 and 24:00 UTC.
func settleEvents(t *testing.T, r *running) {
	t.Helper()
	r.d.state.bus.Flush()
	h := r.d.state.vault.history.h
	h.CatchUp(t.Context())
	if err := h.Settle(); err != nil {
		t.Fatal(err)
	}
}

// kindEvents are the events of a kind in the log of the daemon.
func kindEvents(r *running, kind string) []events.Record {
	var out []events.Record
	for line := range strings.SplitSeq(r.logs.String(), "\n") {
		var rec events.Record
		if strings.HasPrefix(line, `{"schema":"aldap.event.v1"`) && json.Unmarshal([]byte(line), &rec) == nil && rec.Event == kind {
			out = append(out, rec)
		}
	}
	return out
}

// viewsBy are what the employee looked at, by the entries of the key.
func viewsBy(t *testing.T, v *vaultState, key, action string) []string {
	t.Helper()
	es, err := v.plog.Entries(key)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		if e.By == logActor.By && e.Action == action {
			out = append(out, strings.Join(e.What, ","))
		}
	}
	slices.Sort(out)
	return out
}

func TestSealsFile_OneName(t *testing.T) {
	t.Parallel()
	if config.SealsFile != chain.SealsFile {
		t.Errorf("the configuration checks %q, the core writes %q", config.SealsFile, chain.SealsFile)
	}
	if config.EndedFile != dirstate.EndListFile {
		t.Errorf("the configuration checks %q, the core writes %q", config.EndedFile, dirstate.EndListFile)
	}
}

// sealForm is a line of the file of the seals: the time, and of each log its
// name, the numbers of its first and last record, the hash and the term.
var sealForm = regexp.MustCompile(`^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ( [a-z_]+(\.[0-9a-f]{16})?:(\d+-)?\d+:[0-9a-f]{64}(:[0-9]+(x[0-9]+d?)?)?)+$`)

// TestStage38b_Seals is TESTING.md 453 and 482: one line with the ends of
// all logs without a name, none when there is no new record; nothing in the
// file is ever taken out; without the directory there is an alert of the
// role admin and an event, and sign-ins go on.
func TestStage38b_Seals(t *testing.T) {
	r, clk, us, dir := sealedApp(t, "ann")
	c := r.controller()
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "ann", pw)
	r.syncCopy(t)
	waitFor(t, func() bool { return len(sealLines(t, dir)) >= 1 })
	settleEvents(t, r)
	r.d.state.seals.pass()
	was := sealLines(t, dir)
	for _, line := range was {
		if !sealForm.MatchString(line) || !strings.HasPrefix(line, clk.now().UTC().Format(time.DateOnly)) || strings.Contains(line, us[0].ID) || strings.Contains(line, "ann") {
			t.Fatalf("the seal %q", line)
		}
	}
	for _, log := range []string{" actions:", " directory:"} {
		if !strings.Contains(was[len(was)-1], log) {
			t.Errorf("the seal %q lacks%s", was[len(was)-1], log)
		}
	}
	clk.add(sealEvery)
	r.d.state.seals.pass() // no new record
	if got := sealLines(t, dir); !slices.Equal(got, was) {
		t.Fatalf("a seal of a quiet hour: %q", got)
	}
	if err := c.CardViewed(logCtx(), us[0].ID); err != nil {
		t.Fatal(err)
	}
	r.d.state.seals.pass()
	got := sealLines(t, dir)
	if len(got) != len(was)+1 || !slices.Equal(got[:len(was)], was) || !strings.HasPrefix(got[len(was)], clk.now().UTC().Format(time.RFC3339)) {
		t.Fatalf("the seal of an hour with a new record: %q", got)
	}
	was = got
	if a := r.d.sealAlerts(); len(a) != 0 {
		t.Fatalf("alerts: %+v", a)
	}

	// The volume is gone.
	away := dir + ".away"
	if err := os.Rename(dir, away); err != nil {
		t.Fatal(err)
	}
	clk.add(24 * time.Hour)
	for range 2 {
		r.d.state.seals.pass()
	}
	a := r.d.sealAlerts()
	if len(a) != 1 || a[0].Reason != api.SealUnavailable || !a[0].Since.Equal(clk.now()) {
		t.Fatalf("alerts without the volume: %+v", a)
	}
	eventually(t, "the event of the missing seal", func() bool { return len(kindEvents(r, events.PrivacySealFailed)) == 1 })
	if ev := kindEvents(r, events.PrivacySealFailed); len(ev) != 1 || ev[0].Data["reason"] != api.SealUnavailable {
		t.Errorf("the events of one day: %+v", ev)
	}
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Errorf("a sign-in without the volume of the seals: %v", err)
	}
	st, err := r.controller().PrivacyLogState(logCtx())
	if err != nil || st.State != api.SealUnavailable || st.Check == nil || st.Check.Seals != api.SealUnavailable || !st.Check.OK {
		t.Errorf("the state without the volume: %+v, %v", st, err)
	}

	// Back: a sign-in and a view are there to seal.
	if err := c.CardViewed(logCtx(), us[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(away, dir); err != nil {
		t.Fatal(err)
	}
	r.d.state.seals.pass()
	if a := r.d.sealAlerts(); len(a) != 0 || len(sealLines(t, dir)) != len(was)+1 {
		t.Errorf("after the volume came back: %+v, %q", a, sealLines(t, dir))
	}
	out, err := r.controller().VerifyPrivacyLog(logCtx())
	if err != nil || !out.OK || out.SealDays != len(was)+1 || out.Entries == 0 || out.History == 0 || out.LastSeal != clk.now().UTC().Format(time.RFC3339) {
		t.Errorf("the check: %+v, %v", out, err)
	}
}

// TestStage38b_SealDirNotSet: without privacy.seal_dir the role admin has
// an alert until it is set.
func TestStage38b_SealDirNotSet(t *testing.T) {
	r, _, _ := privacyApp(t, "ann")
	waitFor(t, func() bool { return len(r.d.sealAlerts()) == 1 })
	if a := r.d.sealAlerts(); a[0].Reason != api.SealNotSet {
		t.Fatalf("alerts: %+v", a)
	}
	st, err := r.controller().PrivacyLogState(logCtx())
	if err != nil || st.State != api.SealNotSet || st.Last != "" {
		t.Fatalf("the state: %+v, %v", st, err)
	}
	dir := t.TempDir()
	r.reloadWith(t, func(s string) string {
		return strings.Replace(s, "[privacy]\n", fmt.Sprintf("[privacy]\nseal_dir = %q\n", dir), 1)
	})
	waitFor(t, func() bool { return len(r.d.sealAlerts()) == 0 && len(sealLines(t, dir)) >= 1 })
}

// TestStage38b_LogChecked is TESTING.md 452 and 453: the check names the
// record that was changed and the person; the event names nobody; the
// alert stays until a check finds nothing, a new start of the core
// included.
func TestStage38b_LogChecked(t *testing.T) {
	r, _, us, dir := sealedApp(t, "ann")
	v := r.d.state.vault
	key := identity.UUIDKey(us[0].ID)
	c := r.controller()
	if err := c.CardViewed(logCtx(), us[0].ID); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return len(sealLines(t, dir)) >= 1 })
	if out, err := c.VerifyPrivacyLog(logCtx()); err != nil || !out.OK || len(out.Mismatches) != 0 {
		t.Fatalf("an untouched log: %+v, %v", out, err)
	}

	// Whoever writes into the store changes who looked at the card.
	was := rewriteEntry(t, v, key, `"by":"keeper"`, `"by":"nobody"`)
	out, err := c.VerifyPrivacyLog(logCtx())
	if err != nil || out.OK || len(out.Mismatches) != 1 {
		t.Fatalf("a changed record: %+v, %v", out, err)
	}
	if m := out.Mismatches[0]; m.Log != api.LogOfActions || m.Reason != chain.Changed || m.Number == 0 || m.Account != "ann" || m.Action != privacy.ActView || m.Time == nil {
		t.Errorf("the mismatch: %+v", m)
	}
	eventually(t, "the event of the mismatch", func() bool { return len(kindEvents(r, events.PrivacyLogMismatch)) == 1 })
	for _, e := range kindEvents(r, events.PrivacyLogMismatch) {
		raw, err := json.Marshal(e)
		if err != nil || e.Level != events.LevelHigh || strings.Contains(string(raw), "ann") || strings.Contains(string(raw), key) {
			t.Errorf("the event: %s, %v", raw, err)
		}
	}
	mismatch := func(s *sealState) bool {
		return slices.ContainsFunc(s.alerts(), func(a api.Alert) bool { return a.Reason == api.SealMismatch })
	}
	if !mismatch(r.d.state.seals) {
		t.Error("no alert of the mismatch")
	}
	// A core that starts again checks before anything else.
	again := newSealState(v, r.d.state.bus, r.d.state, v.logger(), dir)
	again.pass()
	if !mismatch(again) {
		t.Error("no alert after a new start")
	}

	rewriteEntry(t, v, key, `"by":"nobody"`, `"by":"keeper"`)
	if out, err := c.VerifyPrivacyLog(logCtx()); err != nil || !out.OK || mismatch(r.d.state.seals) || was == "" {
		t.Errorf("the record as it was: %+v, %v", out, err)
	}

	// The file of the seals was put back from an older day.
	if err := os.WriteFile(filepath.Join(dir, config.SealsFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := c.VerifyPrivacyLog(logCtx()); err != nil || out.OK || out.Mismatches[0].Log != api.LogOfSeals || out.Mismatches[0].Reason != chain.Gone {
		t.Errorf("an empty file of seals: %+v, %v", out, err)
	}
}

// rewriteEntry changes the first entry of key that has the text from and
// returns it as it was.
func rewriteEntry(t *testing.T, v *vaultState, key, from, to string) string {
	t.Helper()
	was := ""
	if err := v.st.DataUpdate(func(tx *store.Tx) error {
		keys, err := tx.Keys(store.BucketPrivacyLog)
		if err != nil {
			return err
		}
		for _, k := range keys {
			raw, err := tx.Get(store.BucketPrivacyLog, k)
			if err != nil {
				return err
			}
			if strings.HasPrefix(k, key) && strings.Contains(string(raw), from) {
				was = string(raw)
				return tx.Put(store.BucketPrivacyLog, k, bytes.Replace(raw, []byte(from), []byte(to), 1))
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return was
}

// TestStage38b_ViewsApart: a view of the card hides no other reading of
// the same employee, and the same reading within ten minutes is one entry
// (SPEC §27.6).
func TestStage38b_ViewsApart(t *testing.T) {
	r, clk, us, _ := sealedApp(t, "ann")
	r.syncCopy(t)
	v, c := r.d.state.vault, r.controller()
	key := identity.UUIDKey(us[0].ID)
	for range 2 {
		if err := c.CardViewed(logCtx(), us[0].ID); err != nil {
			t.Fatal(err)
		}
		clk.add(time.Minute)
		if _, err := c.PrepareSignins(logCtx(), signin.Query{Accounts: []string{"ann"}}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.UserLog(logCtx(), "ann", 0, 10); err != nil {
			t.Fatal(err)
		}
	}
	if got, want := viewsBy(t, v, key, privacy.ActView), []string{"", privacy.ViewLog, whatSigninHistory}; !slices.Equal(got, want) {
		t.Errorf("views %q, want %q", got, want)
	}
}

// TestStage38b_ActionsInTheLog: links, requests and a postponed deletion
// are in the log of the person (SPEC §27.6).
func TestStage38b_ActionsInTheLog(t *testing.T) {
	r, _, us, _ := sealedApp(t, "ann", "bea")
	r.syncCopy(t)
	v, c := r.d.state.vault, r.controller()
	ann, bea := identity.UUIDKey(us[0].ID), identity.UUIDKey(us[1].ID)
	if _, err := c.UserLink(logCtx(), "ann", "keeper"); err != nil {
		t.Fatal(err)
	}
	if got := viewsBy(t, v, ann, privacy.ActLink); !slices.Equal(got, []string{privacy.LinkPassword}) {
		t.Errorf("links %q", got)
	}
	req, err := c.RegisterRequest(logCtx(), api.DataRequestNew{Account: "ann", Type: privacy.ReqErase, Note: "A letter."}, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DataRequest(logCtx(), req.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.CloseRequest(logCtx(), req.ID, api.DataRequestClose{Outcome: privacy.OutcomeRefused, Answer: "Needed."}, "keeper"); err != nil {
		t.Fatal(err)
	}
	if got := viewsBy(t, v, ann, privacy.ActRequest); !slices.Equal(got, []string{privacy.RequestClosed, privacy.RequestRegistered}) {
		t.Errorf("requests %q", got)
	}
	if got := viewsBy(t, v, ann, privacy.ActView); !slices.Equal(got, []string{privacy.ViewRequest}) {
		t.Errorf("views %q", got)
	}
	es, err := v.plog.Entries(ann)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.Action == privacy.ActRequest && (e.Request == nil || e.Request.ID != req.ID || e.Purpose != privacy.PurposeRequest) {
			t.Errorf("the entry of a request: %+v", e)
		}
	}

	if _, err := v.dir.DeleteUser(us[1].ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	v.plannedTick(context.Background())
	if _, err := c.PostponeDeletion(logCtx(), bea, api.PlannedPostpone{Days: 5, Reason: "A dispute."}, "keeper"); err != nil {
		t.Fatal(err)
	}
	if got := viewsBy(t, v, bea, privacy.ActPostpone); len(got) != 1 {
		t.Errorf("postponed %q", got)
	}
}

// TestStage38b_ReadsNeedTheLog: data of a person is shown and handed out
// only when the entry in the log is written; changes and sign-ins go on.
func TestStage38b_ReadsNeedTheLog(t *testing.T) {
	r, clk, us, _ := sealedApp(t, "ann")
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "ann", pw)
	r.syncCopy(t)
	v, c := r.d.state.vault, r.controller()
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Fatal(err)
	}
	req, err := c.RegisterRequest(logCtx(), api.DataRequestNew{Account: "ann", Type: privacy.ReqErase, Note: "A letter."}, "keeper")
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		st, err := c.PrivacyLogState(logCtx())
		return err == nil && st.Check != nil && st.Last != ""
	})
	// The end of the chain does not open: no entry can be added.
	if err := v.st.DataUpdate(func(tx *store.Tx) error {
		return tx.Put(store.BucketPrivacyChain, "head", []byte("no JSON"))
	}); err != nil {
		t.Fatal(err)
	}
	for name, read := range map[string]func() error{
		"card of the own directory": func() error { return c.CardViewed(logCtx(), us[0].ID) },
		"card":                      func() error { _, err := c.UserCard(logCtx(), "ann"); return err },
		"log":                       func() error { _, err := c.UserLog(logCtx(), "ann", 0, 10); return err },
		"sign-ins": func() error {
			_, err := c.PrepareSignins(logCtx(), signin.Query{Accounts: []string{"ann"}})
			return err
		},
		"export of the sign-ins": func() error { _, err := c.SignIns(logCtx(), signin.Query{}, true); return err },
		"request":                func() error { _, err := c.DataRequest(logCtx(), req.ID); return err },
		"diagnostic file":        func() error { return c.DiagnosticsPeople(logCtx(), []events.Record{{Account: "ann"}}) },
	} {
		if err := read(); !errors.Is(err, api.ErrUnavailable) {
			t.Errorf("%s without an entry in the log: %v", name, err)
		}
	}
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Errorf("a sign-in: %v", err)
	}
	if _, err := c.UserLink(logCtx(), "ann", "keeper"); err != nil {
		t.Errorf("a link: %v", err)
	}
	// The check of the day finds it, and no volume is blamed.
	clk.add(24 * time.Hour)
	r.d.state.seals.pass()
	a := r.d.sealAlerts()
	if len(a) != 1 || a[0].Reason != api.SealMismatch {
		t.Errorf("alerts: %+v", a)
	}
	st, err := c.PrivacyLogState(logCtx())
	if err != nil || st.Check == nil || st.Check.OK || st.Check.Mismatches[0].Reason != chain.Unreadable {
		t.Errorf("the check: %+v, %v", st, err)
	}
}

// TestStage38b_PeopleOutsideTheCopies: a selection by a name no copy has is
// in the log too: under the account that left the copies, else under the
// name, which the log does not keep and nobody takes for an account.
func TestStage38b_PeopleOutsideTheCopies(t *testing.T) {
	r, _, us, _ := sealedApp(t, "ann", "bea")
	const pw = "Correct-Horse-Battery-7"
	r.setOwnPassword(t, "ann", pw)
	r.syncCopy(t)
	if err := r.userBind(t, "ann", pw); err != nil {
		t.Fatal(err)
	}
	v, c := r.d.state.vault, r.controller()
	kept(t, v, `"event":"bind_ok"`)
	if _, err := v.dir.DeleteUser(us[0].ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	r.syncCopy(t)
	waitFor(t, func() bool { _, err := r.d.findCopyAccount("ann"); return errors.Is(err, api.ErrNotFound) })
	key := identity.UUIDKey(us[0].ID)
	if _, err := c.PrepareSignins(logCtx(), signin.Query{Accounts: []string{"ann"}}); err != nil {
		t.Fatal(err)
	}
	if got := viewsBy(t, v, key, privacy.ActView); !slices.Equal(got, []string{whatSigninHistory}) {
		t.Errorf("views of a person outside the copies: %q", got)
	}

	const stranger = "former.person@example.org"
	if _, err := c.PrepareSignins(logCtx(), signin.Query{Accounts: []string{stranger}}); err != nil {
		t.Fatal(err)
	}
	nameKey, err := v.logNameKey(strings.ToUpper(stranger))
	if err != nil {
		t.Fatal(err)
	}
	if got := viewsBy(t, v, nameKey, privacy.ActView); !slices.Equal(got, []string{whatSigninHistory}) {
		t.Errorf("views of an unknown name: %q", got)
	}
	l, err := c.UserLog(logCtx(), stranger, 0, 10)
	if err != nil || l.Total != 2 {
		t.Errorf("the log of an unknown name: %+v, %v", l, err)
	}
	if _, err := c.UserLog(logCtx(), "never.seen", 0, 10); !errors.Is(err, api.ErrNotFound) {
		t.Errorf("the log of a name nobody asked for: %v", err)
	}
	if err := v.st.ForEach(store.BucketPrivacyLog, func(k string, raw []byte) error {
		if strings.Contains(k+string(raw), "former") {
			t.Errorf("the log keeps the name: %q %s", k, raw)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	accounts, err := v.plog.Accounts()
	if err != nil || accounts[nameKey] || !accounts[key] {
		t.Errorf("accounts of the log: %v, %v", accounts, err)
	}
	r.syncCopy(t)
	recs, err := v.lostRecords()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := recs[nameKey]; ok {
		t.Error("an unknown name has a record of lost access")
	}
}
