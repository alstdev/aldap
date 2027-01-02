package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/chain"
	"aldap/internal/directory"
	"aldap/internal/identity"
	"aldap/internal/store"
)

// linkedApp is loggedApp with every record linked and sealed.
func linkedApp(t *testing.T) (r *running, clk *webClock, id, dir string) {
	t.Helper()
	r, clk, u, dir, _ := loggedApp(t)
	clk.add(2 * sealEvery)
	if err := r.d.state.vault.history.h.Settle(); err != nil {
		t.Fatal(err)
	}
	r.d.state.seals.pass()
	if out := verified(t, r); !out.OK {
		t.Fatalf("as written: %+v", out)
	}
	return r, clk, u.ID, dir
}

// recordOf returns the first record of bucket that has text.
func recordOf(tx chain.LogTx, bucket, text string) (key string, rec map[string]any, err error) {
	keys, err := tx.Keys(bucket)
	if err != nil {
		return "", nil, err
	}
	for _, k := range keys {
		raw, err := tx.Get(bucket, k)
		if err != nil {
			return "", nil, err
		}
		if bytes.Contains(raw, []byte(text)) {
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			return k, rec, d.Decode(&rec)
		}
	}
	return "", nil, fmt.Errorf("no record of %s has %s", bucket, text)
}

func putRecord(tx chain.LogTx, bucket, key string, rec map[string]any) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return tx.Put(bucket, key, raw)
}

// noteIn adds a note to a chain as the program writes one.
func noteIn(tx chain.LogTx, bucket string, at time.Time, kind string, data any) error {
	w, err := chain.Open(tx, bucket)
	if err != nil {
		return err
	}
	if err := w.Note(at, kind, data); err != nil {
		return err
	}
	return w.Close()
}

func checkedOf(t *testing.T, out *api.LogCheck, log string) api.LogChecked {
	t.Helper()
	i := slices.IndexFunc(out.Logs, func(l api.LogChecked) bool { return l.Log == log })
	if i < 0 {
		t.Fatalf("%s is not checked: %+v", log, out.Logs)
	}
	return out.Logs[i]
}

// TestStage38f_CheckpointBelievesTheSeals is TESTING.md 587: a record of any
// log of the store that is gone within its term is named, whatever limit
// the log itself says, and the alert follows.
func TestStage38f_CheckpointBelievesTheSeals(t *testing.T) {
	r, clk, id, _ := linkedApp(t)
	v := r.d.state.vault
	for _, x := range []struct {
		log, records, chain, text string
		dir                       bool
	}{
		{api.LogOfSignins, store.BucketSigninHistory, store.BucketSigninChain, `"event":"bind_ok"`, false},
		{api.LogOfValues, store.BucketChangeValues, store.BucketValuesChain, "log.level", false},
		{api.LogOfCardValues, store.BucketDirValues, store.BucketDirValuesChain, "Engineer", true},
	} {
		do := func(tx chain.LogTx) error {
			k, _, err := recordOf(tx, x.records, x.text)
			if err != nil {
				return err
			}
			if err := tx.Delete(x.records, k); err != nil {
				return err
			}
			return tx.Put(x.chain, "start", []byte(`{"n":0,"h":null,"before":"2100-01-01T00:00:00Z"}`))
		}
		var err error
		if x.dir {
			err = v.st.DirectoryUpdate(func(tx *store.DirTx) error { return do(tx) })
		} else {
			err = v.st.DataUpdate(func(tx *store.Tx) error { return do(tx) })
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	clk.add(24 * time.Hour)
	if err := r.controller().CardViewed(logCtx(), id); err != nil {
		t.Fatal(err)
	}
	r.d.state.seals.pass()
	out := verified(t, r)
	for _, log := range []string{api.LogOfSignins, api.LogOfValues, api.LogOfCardValues} {
		if !slices.ContainsFunc(out.Mismatches, func(m api.LogMismatch) bool { return m.Log == log && m.Reason == chain.Missing }) {
			t.Errorf("%s: not named in %+v", log, out.Mismatches)
		}
	}
	wantAlerts(t, r, api.SealMismatch)
}

// TestStage38f_NotedRecordsAreShown is TESTING.md 588: the check says for
// every log how many records match only by a note and since when. A note
// alone proves nothing, so an anonymisation nobody made is seen there.
func TestStage38f_NotedRecordsAreShown(t *testing.T) {
	r, clk, id, _ := linkedApp(t)
	v := r.d.state.vault
	u, err := v.dir.User(id)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := v.dir.CreateUser(directory.UserInput{UID: sptr("bob"), SN: sptr("Example"), CN: sptr("Person bob"), Parent: &u.Parent}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if err := r.controller().CardViewed(logCtx(), id); err != nil {
		t.Fatal(err)
	}
	clk.add(sealEvery)
	r.d.state.seals.pass()
	out := verified(t, r)
	for _, l := range out.Logs {
		if l.Noted != 0 || l.NotedAt != nil {
			t.Errorf("untouched: %+v", l)
		}
	}
	at := clk.now()
	long := at.AddDate(0, 0, -30) // the notes say they are old
	if err := v.st.DataUpdate(func(tx *store.Tx) error {
		// The names are taken out of a sign-in.
		k, rec, err := recordOf(tx, store.BucketSigninHistory, `"event":"bind_ok"`)
		if err != nil {
			return err
		}
		for _, f := range []string{"account", "account_hash", "account_key", "zn"} {
			delete(rec, f)
		}
		if err := putRecord(tx, store.BucketSigninHistory, k, rec); err != nil {
			return err
		}
		if err := noteIn(tx, store.BucketSigninChain, long, "forgotten", map[string]any{"numbers": []any{rec["n"]}}); err != nil {
			return err
		}
		// A view of the card of ann becomes one of the card of bob.
		keys, err := tx.Keys(store.BucketPrivacyLog)
		if err != nil {
			return err
		}
		from, to := identity.UUIDKey(id), identity.UUIDKey(bob.ID)
		for _, k := range keys {
			if !strings.HasPrefix(k, from) {
				continue
			}
			raw, err := tx.Get(store.BucketPrivacyLog, k)
			if err != nil {
				return err
			}
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				return err
			}
			if err := tx.Put(store.BucketPrivacyLog, to+strings.TrimPrefix(k, from), raw); err != nil {
				return err
			}
		}
		return noteIn(tx, store.BucketPrivacyChain, long, "moved", map[string]any{"pairs": map[string]string{from: to}})
	}); err != nil {
		t.Fatal(err)
	}
	clk.add(sealEvery)
	r.d.state.seals.pass()
	out = verified(t, r)
	if !out.OK {
		t.Fatalf("%+v", out.Mismatches)
	}
	for _, log := range []string{api.LogOfSignins, api.LogOfActions} {
		l := checkedOf(t, &out, log)
		if l.Noted == 0 || l.NotedAt == nil || l.NotedAt.Before(at.Add(-time.Second)) {
			t.Errorf("%s: %d records, the last at %v, want since %s", log, l.Noted, l.NotedAt, at)
		}
	}
	if l := checkedOf(t, &out, api.LogOfValues); l.Noted != 0 || l.NotedAt != nil {
		t.Errorf("%+v", l)
	}
}
