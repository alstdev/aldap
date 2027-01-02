package signin

import (
	"encoding/json"
	"testing"
	"time"

	"aldap/internal/chain"
	"aldap/internal/events"
	"aldap/internal/store"
)

// TestStage38f_NotedNames: a note excuses a record without its names, and
// one that moved with its account; it never excuses a record that names
// somebody else. The check counts the records a note excused.
func TestStage38f_NotedNames(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name, as, to string
		want         string
	}{
		{"somebody else, by the word of the check", "named", "kb", chain.Changed},
		{"somebody else, by no word", "", "kb", chain.Changed},
		{"nobody", "", "", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			f.h.Note(keyed("ka", rec(events.BindFail, "alice", "wiki", "192.0.2.10", t0)))
			f.h.Note(keyed("kb", rec(events.BindFail, "bob", "wiki", "192.0.2.10", t0)))
			if err := f.h.Settle(); err != nil {
				t.Fatal(err)
			}
			sealed := f.end(t)
			if st := f.check(t, chain.CheckOptions{Points: []chain.Point{sealed}, Kept: 1}); bad(st) != "" || st.Noted.Records != 0 {
				t.Fatalf("untouched: %+v, noted %+v", st.Bad, st.Noted)
			}
			f.now = f.now.Add(time.Hour)
			if err := f.st.DataUpdate(func(tx *store.Tx) error {
				keys, err := tx.Keys(store.BucketSigninHistory)
				if err != nil {
					return err
				}
				for _, k := range keys {
					raw, err := tx.Get(store.BucketSigninHistory, k)
					if err != nil {
						return err
					}
					if s, err := decodeStored(k, raw); err != nil || s.Key != "ka" {
						continue
					}
					all := map[string]any{}
					if err := json.Unmarshal(raw, &all); err != nil {
						return err
					}
					for _, field := range []string{"account", "account_hash", "account_key", "zn"} {
						delete(all, field)
					}
					if tt.to != "" {
						all["account"], all["account_key"] = "bob", tt.to
					}
					var n uint64
					if err := json.Unmarshal(raw, &struct {
						N *uint64 `json:"n"`
					}{&n}); err != nil {
						return err
					}
					if raw, err = json.Marshal(all); err != nil {
						return err
					}
					if err := tx.Put(store.BucketSigninHistory, k, raw); err != nil {
						return err
					}
					w, err := chain.Open(tx, store.BucketSigninChain)
					if err != nil {
						return err
					}
					if err := w.Note(f.now, "forgotten", map[string]any{"numbers": []uint64{n}, "as": tt.as}); err != nil {
						return err
					}
					return w.Close()
				}
				t.Error("no record of ka")
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			st := f.check(t, chain.CheckOptions{Points: []chain.Point{sealed}, Kept: 1})
			if bad(st) != tt.want {
				t.Fatalf("%+v, want %q", st.Bad, tt.want)
			}
			if tt.want == "" && (st.Noted.Records != 1 || !st.Noted.At.Equal(f.now)) {
				t.Errorf("noted %+v", st.Noted)
			}
		})
	}
}
