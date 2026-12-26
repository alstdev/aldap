package privacy

import (
	"testing"
	"time"

	"aldap/internal/chain"
)

// TestStage38d_DeletedEarly covers N36: entries deleted before the end of
// their term are found, whatever limit the deletion itself wrote down, and
// without a single seal too.
func TestStage38d_DeletedEarly(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeVault)
	f.now = time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	seals := make([]chain.Point, 0, 5)
	for range 5 {
		if err := f.log.Record("k1", LogEntry{Action: ActExport, By: "admin", Purpose: PurposeAccount}); err != nil {
			t.Fatal(err)
		}
		h, err := f.log.Head()
		if err != nil {
			t.Fatal(err)
		}
		seals = append(seals, chain.Point{Day: f.now.Format(time.DateOnly), Head: h})
		f.now = f.now.AddDate(0, 0, 1)
	}
	if st := check(t, f.log, seals...); st.Bad != nil {
		t.Fatalf("before: %+v", st.Bad)
	}
	if n, err := f.log.Prune(f.now); err != nil || n != 5 {
		t.Fatal(n, err)
	}
	st := check(t, f.log, seals...)
	if st.Bad == nil || st.Bad.Reason != chain.Early || st.Bad.Date != "2026-05-01" || st.Bad.Number != seals[0].N+1 || st.Bad.To != seals[4].N {
		t.Errorf("with the seals: %+v", st.Bad)
	}
	if st := check(t, f.log); st.Bad == nil || st.Bad.Reason != chain.Early {
		t.Errorf("without seals: %+v", st.Bad)
	}
	// Two years later the same deletion is lawful.
	f.now = time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)
	if st := check(t, f.log, seals...); st.Bad != nil {
		t.Errorf("after the term: %+v", st.Bad)
	}
}

// TestStage38d_YearByUTC covers N38: the years of the log end by UTC, so a
// deletion at the end of the term matches the seals in every time zone.
func TestStage38d_YearByUTC(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]int{"UTC": 0, "east": 14, "west": -12} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			zone := time.FixedZone(name, off*3600)
			f := newFixture(t, ModeVault)
			var seals []chain.Point
			// From 30 December 2024 to 1 January 2025, by UTC.
			for h := 0; h < 72; h += 3 {
				f.now = time.Date(2024, 12, 30, h, 10, 0, 0, time.UTC).In(zone)
				if h%24 == 0 {
					head, err := f.log.Head()
					if err != nil {
						t.Fatal(err)
					}
					if head.N > 0 {
						seals = append(seals, chain.Point{Day: f.now.UTC().Format(time.DateOnly), Head: head})
					}
				}
				if err := f.log.Record("k1", LogEntry{Action: ActChange, By: "admin", Purpose: PurposeAccount}); err != nil {
					t.Fatal(err)
				}
			}
			f.now = time.Date(2026, 1, 2, 3, 0, 0, 0, zone)
			// The 16 entries of 2024 go, those of 2025 stay.
			if n, err := f.log.Prune(RetentionCut(f.now)); err != nil || n != 16 {
				t.Fatal(n, err)
			}
			if st := check(t, f.log, seals...); st.Bad != nil || st.Entries != 8 {
				t.Errorf("after the term: %+v, %+v", st, st.Bad)
			}
		})
	}
}
