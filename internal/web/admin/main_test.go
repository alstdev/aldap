package admin

import (
	"os"
	"runtime/debug"
	"testing"
)

// TestMain keeps the heap of the package small. Under -race the tests of
// the console take several gigabytes, and make ci runs the other packages
// next to them in the same memory: a soft limit makes the collector run
// before the heap grows to twice what is live.
func TestMain(m *testing.M) {
	debug.SetMemoryLimit(2 << 30)
	os.Exit(m.Run())
}
