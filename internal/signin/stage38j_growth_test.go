package signin

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// TestGrowth_YearInTheDocument (scenario 649): docs/limitations.md names how
// many records of an hour somebody without an account can cause in all classes
// together, and how much they take on the disk in the longest term. The first
// number comes from the bounds in the code, the second from records of the
// greatest length there is; the document may round it up, never down.
func TestGrowth_YearInTheDocument(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "limitations.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Join(strings.Fields(string(doc)), " ")
	number := func(pattern string) float64 {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if m == nil {
			t.Fatalf("docs/limitations.md does not say %q", pattern)
		}
		n, err := strconv.ParseFloat(strings.ReplaceAll(m[1], " ", ""), 64)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}

	// The locks of the web sign-in have a class for each of the two pages.
	perHour := maxRefused + maxWrong + maxWrongKnown + maxLocks + 2*maxLocks + len(outside)*maxOutside
	if got := number(`(\d+ \d+) records an hour in all classes together`); int(got) != perHour {
		t.Errorf("the document says %.0f records an hour, the bounds of the classes make %d", got, perHour)
	}

	// The record of a search names its filter, its base and its attributes;
	// every other one has a name of maxName bytes at most.
	name := func(i int) string { return fmt.Sprintf("%06d", i) + strings.Repeat("\u0001", maxName/6) }
	const (
		app = "application-with-a-long-name-of-64-characters-0123456789-0123456"
		ip  = "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"
	)
	ordinary := sizeOnDisk(t, func(i int) events.Record {
		r := rec(events.OpDenied, name(i), app, ip, t0)
		r.Data = map[string]any{"op": "extended", "oid": fmt.Sprintf("%06d", i) + strings.Repeat("9", 122)}
		return r
	})
	search := sizeOnDisk(t, func(i int) events.Record {
		attrs := make([]string, 64)
		for j := range attrs {
			attrs[j] = fmt.Sprintf("%06d%02d", i, j) + strings.Repeat("a", 120)
		}
		r := rec(events.Recon, name(i), app, ip, t0)
		r.Data = map[string]any{"signature": "msds_dump", "filter_norm": strings.Repeat(`\01`, 4096), "base": strings.Repeat("\u0001", 1024), "attrs": attrs}
		return r
	})
	const hours = 365 * 24
	bytes := func(records, size int64) float64 { return float64(records) * float64(size) * hours }
	year := (bytes(int64(perHour-maxOutside), ordinary) + bytes(maxOutside, search)) / (1 << 40)
	t.Logf("%d records an hour, %d bytes each on the disk, of a search %d: %.2f TiB a year", perHour, ordinary, search, year)
	if got := number(`at most about (\d+\.\d+) TiB`); got < year || got > 1.25*year {
		t.Errorf("the document says %.2f TiB a year, the records take %.2f", got, year)
	}
}

// sizeOnDisk is how many bytes of the file of the store one record of an
// event takes when the hour is full of them.
func sizeOnDisk(t *testing.T, mk func(i int) events.Record) int64 {
	t.Helper()
	f := newFixture(t)
	size := func() int64 {
		st, err := os.Stat(filepath.Join(f.dir, store.VaultFile))
		if err != nil {
			t.Fatal(err)
		}
		return st.Size()
	}
	before, n := size(), int64(0)
	for h := range 3 {
		f.now = t0.Add(time.Duration(h) * time.Hour)
		for i := range maxOutside {
			r := mk(i)
			r.Time = f.now
			f.h.Note(r)
			if n++; n%200 == 0 {
				f.flush(t)
			}
		}
	}
	f.flush(t)
	if got := len(f.every(t)); int64(got) != n {
		t.Fatalf("%d records are kept, want %d", got, n)
	}
	return (size() - before) / n
}
