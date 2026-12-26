//go:build cgo

package egress

import (
	"errors"
	"syscall"
	"testing"
)

// TestLimit_Cgo: a build with cgo has threads Go does not know, so it says
// that nothing is limited instead of limiting some of them.
func TestLimit_Cgo(t *testing.T) {
	t.Parallel()
	state, err := Limit(Rule{Port: 443, Names: true})
	if state != None || !errors.Is(err, syscall.ENOTSUP) && !errors.Is(err, ErrUnsupported) {
		t.Errorf("%s, %v", state, err)
	}
}
