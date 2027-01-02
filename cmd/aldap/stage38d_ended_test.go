package main

// What the list outside the store repeats after a restore from an older
// backup: the longer block, the end date, a disable of a person marked for
// deletion, and the erasure of one who had been disabled (SPEC §42.12). The
// people are made up.

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/identity"
)

const endedPW = "Correct-Horse-Battery-7"

// TestStage38d_LongerBlockAfterBackup: of the block of the backup and the
// one of the list the one that ends later holds.
func TestStage38d_LongerBlockAfterBackup(t *testing.T) {
	r, clk, us, _ := sealedApp(t, "bea", "carl", "dora")
	v, ctl, ctx := r.d.state.vault, r.controller(), context.Background()
	soon, later := clk.now().Add(24*time.Hour), clk.now().Add(72*time.Hour)
	block := func(uid, reason string, until *time.Time) {
		t.Helper()
		if _, err := ctl.BlockSet(ctx, api.BlockRequest{Account: uid, Reason: reason, Until: until}, "admin", api.BlockSourceAPI, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	block("bea", "for a day", &soon)
	block("carl", "for a day", &soon)
	block("dora", "for three days", &later)
	v.ended.pass()
	backup := backupOf(t, r)
	clk.add(time.Hour)
	for uid, until := range map[string]*time.Time{"bea": nil, "carl": &later, "dora": &soon} {
		if err := ctl.BlockRemove(ctx, uid, "admin", api.BlockSourceAPI, "admin"); err != nil {
			t.Fatal(err)
		}
		block(uid, "again", until)
	}
	r2 := restored(t, r, backup, nil)
	v2 := r2.d.state.vault
	r2.d.state.bus.Flush()
	if evs := kindEvents(r2, events.EndedAccessRepeated); len(evs) != 1 || evs[0].Data["blocked"] != 2.0 {
		t.Errorf("events: %+v", evs)
	}
	check := func(when string) {
		t.Helper()
		for i, want := range []struct {
			until  time.Time
			source string
			reason string
		}{{source: dirstate.SourceRestore}, {until: later, source: dirstate.SourceRestore}, {until: later, source: api.BlockSourceAPI, reason: "for three days"}} {
			b, ok := v2.blocks.Find(identity.UUIDKey(us[i].ID))
			if !ok || !b.Until.Truncate(time.Second).Equal(want.until.Truncate(time.Second)) || b.Source != want.source || b.Reason != want.reason || b.Account != us[i].UID {
				t.Errorf("%s, %s: %+v, want %+v", when, us[i].UID, b, want)
			}
		}
	}
	check("after the restore")
	v2.ended.pass()
	check("after a pass over the list")
}

// TestStage38d_EndDateAfterBackup: an end date set or brought forward after
// the backup comes back; one moved later or taken away does not.
func TestStage38d_EndDateAfterBackup(t *testing.T) {
	r, clk, us, seals := sealedApp(t, "eve", "finn", "gus", "hana")
	v := r.d.state.vault
	now := time.Now().UTC().Truncate(time.Second)
	past, soon, late := now.Add(-24*time.Hour), now.Add(30*24*time.Hour), now.Add(90*24*time.Hour)
	set := func(i int, at time.Time) {
		t.Helper()
		var text string
		if !at.IsZero() {
			text = at.Format(time.RFC3339)
		}
		if _, err := v.dir.UpdateUser(us[i].ID, directory.UserInput{Expires: &text}, "admin"); err != nil {
			t.Fatal(err)
		}
	}
	r.setOwnPassword(t, "eve", endedPW)
	r.setOwnPassword(t, "gus", endedPW)
	set(1, late)
	set(2, soon)
	set(3, soon)
	v.ended.pass()
	backup := backupOf(t, r)
	clk.add(time.Hour)
	set(0, past)
	set(1, soon)
	set(2, late)
	set(3, time.Time{})
	v.ended.pass()
	key := func(i int) string { return identity.UUIDKey(us[i].ID) }
	if lines := endedLines(t, seals); !slices.Contains(lines, "ends "+key(0)) || !slices.Contains(lines, "ends "+key(3)) {
		t.Errorf("the list has no end dates: %q", lines)
	}
	r2 := restored(t, r, backup, nil)
	v2 := r2.d.state.vault
	if err := r2.userBind(t, "eve", endedPW); err == nil {
		t.Error("the access ended after the backup is back")
	}
	if err := r2.userBind(t, "gus", endedPW); err != nil {
		t.Errorf("gus signs in: %v", err)
	}
	r2.d.state.bus.Flush()
	if evs := kindEvents(r2, events.EndedAccessRepeated); len(evs) != 1 || evs[0].Data["expired"] != 2.0 {
		t.Errorf("events: %+v", evs)
	}
	for i, want := range []time.Time{past, soon, soon, soon} {
		u, err := v2.dir.User(us[i].ID)
		if err != nil || u.Expires == nil || !u.Expires.Equal(want) {
			t.Errorf("%s: %v %v, want %v", us[i].UID, u.Expires, err, want)
		}
	}
	// A decision made now counts.
	var none string
	if _, err := v2.dir.UpdateUser(us[0].ID, directory.UserInput{Expires: &none}, "admin"); err != nil {
		t.Fatal(err)
	}
	v2.ended.pass()
	v2.ended.pass()
	if u, err := v2.dir.User(us[0].ID); err != nil || u.Expires != nil {
		t.Errorf("the end date came back again: %v %v", u.Expires, err)
	}
}

// TestStage38d_DisabledThenErasedAfterBackup: a person disabled and then
// erased after the backup is erased again by the next pass of deletion.
func TestStage38d_DisabledThenErasedAfterBackup(t *testing.T) {
	r, clk, us, _ := sealedApp(t, "dana")
	v, ctx := r.d.state.vault, context.Background()
	r.setOwnPassword(t, "dana", endedPW)
	v.plannedTick(ctx)
	v.ended.pass()
	backup := backupOf(t, r)
	clk.add(time.Hour)
	yes := true
	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{Disabled: &yes}, "admin"); err != nil {
		t.Fatal(err)
	}
	v.plannedTick(ctx)
	for days := 0; ; days++ {
		if days == 400 {
			t.Fatal("not erased")
		}
		passAfter(clk, v, 1)
		if _, err := v.dir.User(us[0].ID); err != nil {
			break
		}
	}
	v.ended.pass()
	r2 := restored(t, r, backup, nil)
	v2 := r2.d.state.vault
	if u, err := v2.dir.User(us[0].ID); err != nil || !u.Disabled || u.Deleted == nil {
		t.Errorf("after the restore: %+v %v", u, err)
	}
	v2.plannedTick(ctx)
	passAfter(clk, v2, 1)
	if u, err := v2.dir.User(us[0].ID); !errors.Is(err, directory.ErrNotFound) {
		t.Errorf("the erased person is back: disabled %v, marked %v, %v", u.Disabled, u.Deleted, err)
	}
	if has, err := v2.pw.HasSecrets(identity.UUIDKey(us[0].ID)); err != nil || has {
		t.Errorf("the secrets of the erased person are back: %v %v", has, err)
	}
}

// TestStage38d_MarkedThenDisabledAfterBackup: a disable made after the
// backup holds when the mark for deletion of the backup is taken away.
func TestStage38d_MarkedThenDisabledAfterBackup(t *testing.T) {
	r, clk, us, _ := sealedApp(t, "dana")
	v := r.d.state.vault
	if _, err := v.dir.DeleteUser(us[0].ID, nil, "admin"); err != nil {
		t.Fatal(err)
	}
	v.ended.pass()
	backup := backupOf(t, r)
	clk.add(time.Hour)
	if _, err := v.dir.RestoreUser(us[0].ID, "admin"); err != nil {
		t.Fatal(err)
	}
	yes := true
	if _, err := v.dir.UpdateUser(us[0].ID, directory.UserInput{Disabled: &yes}, "admin"); err != nil {
		t.Fatal(err)
	}
	v.ended.pass()
	r2 := restored(t, r, backup, nil)
	v2 := r2.d.state.vault
	v2.ended.pass()
	if u, err := v2.dir.RestoreUser(us[0].ID, "admin"); err != nil || !u.Disabled {
		t.Errorf("the mark taken away: disabled %v, %v", u.Disabled, err)
	}
}
