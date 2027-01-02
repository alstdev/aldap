package privacy

import (
	"strings"
	"testing"

	"aldap/internal/store"
)

// moveEntries does what versions before 0.122.0 did when the key of an account
// changed: the entries of the log go to the other key, and the chain notes it.
// The check of the log still reads these notes (SPEC §50.4).
func moveEntries(t *testing.T, l *Log, from, to string) {
	t.Helper()
	n := 0
	if err := l.st.DataUpdate(func(tx *store.Tx) error {
		keys, err := tx.Keys(store.BucketPrivacyLog)
		if err != nil {
			return err
		}
		for _, k := range keys {
			after, ok := strings.CutPrefix(k, logPrefix(from))
			if !ok {
				continue
			}
			raw, err := tx.Get(store.BucketPrivacyLog, k)
			if err != nil {
				return err
			}
			if err := tx.Put(store.BucketPrivacyLog, logPrefix(to)+after, raw); err != nil {
				return err
			}
			if err := tx.Delete(store.BucketPrivacyLog, k); err != nil {
				return err
			}
			n++
		}
		w, err := l.open(tx)
		if err != nil {
			return err
		}
		if err := w.Note(l.now(), noteMoved, movedNote{Pairs: map[string]string{from: to}}); err != nil {
			return err
		}
		return w.Close()
	}); err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("no entry of %q", from)
	}
}
