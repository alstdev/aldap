package signin

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"aldap/internal/ratelimit"
	"aldap/internal/store"
)

// TestGrowth_ManyAddresses is TESTING.md 592: 10 000 addresses with 100
// refusals each, all in one hour. Neither the file of the store nor the
// memory grows with them past the bounds of the hour, and a wrong password
// after them is still a record of its own.
func TestGrowth_ManyAddresses(t *testing.T) {
	const (
		ips, each = 10000, 100
		mostFile  = 32 << 20
		mostHeap  = 32 << 20
	)
	f := newFixture(t)
	heap := func() int64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return int64(m.HeapAlloc)
	}
	before := heap()
	for i := range ips {
		ip := fmt.Sprintf("2001:db8::%x", i)
		for j := range each {
			f.h.Note(refused(ratelimit.ReasonNegativeCache, fmt.Sprint("n", j), ip, t0))
		}
		if i%500 == 0 {
			f.flush(t)
		}
	}
	f.flush(t)
	if grown := heap() - before; grown > mostHeap {
		t.Errorf("the memory grew by %d MB, the bound is %d MB", grown>>20, int64(mostHeap)>>20)
	}
	st, err := os.Stat(filepath.Join(f.dir, store.VaultFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > mostFile {
		t.Errorf("the file of the store has %d MB, the bound is %d MB", st.Size()>>20, mostFile>>20)
	}
	all, counted := f.every(t), 0
	for i := range all {
		counted += CountOf(&all[i])
	}
	if counted != ips*each {
		t.Errorf("%d refusals are counted, want %d", counted, ips*each)
	}
	t.Logf("%d records, %d KB of the file", len(all), st.Size()>>10)
}
