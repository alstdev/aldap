package signin

import (
	"encoding/json"
	"testing"
	"time"

	"aldap/internal/store"
)

// moveRecords does what versions before 0.122.0 did when the key of an account
// changed: the records go to the other key, and the chain notes it. The check
// of the log still reads these notes (SPEC §50.4).
func (f *fixture) moveRecords(t *testing.T, now time.Time, from, to string) {
	t.Helper()
	n := 0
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
			s, err := decodeStored(k, raw)
			if err != nil {
				return err
			}
			if s.Key != from {
				continue
			}
			s.Key, s.AccountKey = to, to
			if raw, err = json.Marshal(s); err != nil {
				return err
			}
			if err := tx.Put(store.BucketSigninHistory, k, raw); err != nil {
				return err
			}
			n++
		}
		w, err := log.Open(tx)
		if err != nil {
			return err
		}
		if err := w.Note(now, "moved", map[string]any{"pairs": map[string]string{from: to}}); err != nil {
			return err
		}
		return w.Close()
	}); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("no record of %q", from)
	}
}
