package changes

import (
	"testing"

	"aldap/internal/chain"
	"aldap/internal/store"
)

// TestStage38f_NoNotesOfPeople: the log of values of the settings names
// nobody it could forget: a note that says so is not of this program.
func TestStage38f_NoNotesOfPeople(t *testing.T) {
	for _, kind := range []string{"forgotten", "removed"} {
		t.Run(kind, func(t *testing.T) {
			at := t0
			l, st, _ := newLog(t, &at)
			if err := l.Add("a.admin", "192.0.2.10", []Change{{Field: "web.portal.org_name", From: `"a"`, To: `"b"`, Origin: OriginConsole}}); err != nil {
				t.Fatal(err)
			}
			check := func() chain.State {
				t.Helper()
				got, err := l.Check(chain.CheckOptions{Lawful: at.AddDate(0, 0, -90)})
				if err != nil {
					t.Fatal(err)
				}
				return got
			}
			if got := check(); got.Bad != nil || got.Records != 1 {
				t.Fatalf("%+v", got)
			}
			if err := st.DataUpdate(func(tx *store.Tx) error {
				w, err := chain.Open(tx, linked.Chain)
				if err != nil {
					return err
				}
				if err := w.Note(at, kind, map[string]any{"numbers": []uint64{2}}); err != nil {
					return err
				}
				return w.Close()
			}); err != nil {
				t.Fatal(err)
			}
			if got := check(); got.Bad == nil || got.Bad.Reason != chain.Changed || got.Noted.Records != 0 {
				t.Errorf("%+v, %+v", got, got.Bad)
			}
		})
	}
}
