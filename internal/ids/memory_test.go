package ids

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"aldap/internal/config"
)

// keptOf counts the history of all addresses anew.
func (e *Engine) keptOf() int {
	n := 0
	for _, s := range e.sources {
		n += s.size()
	}
	return n
}

// TestHistory_BoundedOverAllAddresses: what refused binds leave with the
// detectors does not grow with the number of addresses they come from.
func TestHistory_BoundedOverAllAddresses(t *testing.T) {
	const addresses, binds, limit = 60, 2500, 128 << 20 // the history and the indicators, with their names
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	e.cfg.Spray.Enabled, e.cfg.Stuffing.Enabled, e.cfg.SlowBrute.Enabled, e.cfg.Enumeration.Enabled = false, false, false, false // each bind reads the whole history
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	name := strings.Repeat("x", 200)
	hash := func(i int) string { return fmt.Sprintf("%064d", i) }
	for i := range binds {
		now = now.Add(time.Second)
		for a := range addresses {
			n := i*addresses + a
			e.Bind(BindObs{Profile: "app", IP: fmt.Sprintf("192.0.2.%d", a), Account: fmt.Sprint(name, n), PwHash: hash(n), Reason: "rate_limited"})
		}
		if e.kept > maxKept {
			t.Fatalf("%d attempts and names are kept", e.kept)
		}
	}
	if after := heap(); after > before+limit {
		t.Errorf("%d addresses with %d refused binds each take %d MB", addresses, binds, (after-before)>>20)
	}
	if got := e.keptOf(); got != e.kept || got < maxKept/2 {
		t.Errorf("kept: %d, counted %d", e.kept, got)
	}
	for ip, s := range e.sources {
		if len(s.attempts) < enough(e.cfg) {
			t.Errorf("%s: %d attempts are fewer than the detectors need", ip, len(s.attempts))
		}
	}
	now = now.Add(24 * time.Hour)
	e.Tick()
	if e.kept != 0 || len(e.sources) != 0 {
		t.Errorf("a day after: %d attempts and names of %d addresses", e.kept, len(e.sources))
	}
}

// TestHistory_ManyAddresses: many addresses with a few binds each give way
// one after another; those of an attack stay.
func TestHistory_ManyAddresses(t *testing.T) {
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	n := e.cfg.Spray.MinAccounts
	for i := range n {
		e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: fmt.Sprintf("u%d", i), PwHash: "same"})
	}
	if len(e.Attacks()) != 1 {
		t.Fatalf("attacks: %+v", e.Attacks())
	}
	now = now.Add(time.Second)
	for i := range maxKept {
		e.Bind(BindObs{Profile: "app", IP: fmt.Sprintf("2001:db8::%x", i), Account: "alice.adams", PwHash: "h"})
	}
	if e.kept > maxKept || e.keptOf() != e.kept {
		t.Errorf("kept: %d, counted %d", e.kept, e.keptOf())
	}
	if s := e.sources[stage38fIP]; s == nil || len(s.attempts) != n {
		t.Error("the address of the attack is forgotten")
	}
}

// TestHistory_BlockedAddressDoesNotGrow: the refused binds of a locked
// address do not add to its history more than the detectors need, and an
// attack from it is told all the same.
func TestHistory_BlockedAddressDoesNotGrow(t *testing.T) {
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	need := enough(e.cfg)
	for i := range 5000 {
		now = now.Add(100 * time.Millisecond)
		e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: fmt.Sprintf("u%d", i), PwHash: fmt.Sprintf("h%d", i), Reason: "ip_locked", Blocked: true})
		if s := e.sources[stage38fIP]; len(s.attempts) > need || len(s.streak) > need {
			t.Fatalf("%d attempts and %d names of a locked address", len(s.attempts), len(s.streak))
		}
	}
	kinds := map[string]bool{}
	for _, a := range e.Attacks() {
		kinds[a.Kind] = true
	}
	if !kinds[KindStuffing] || !kinds[KindEnumeration] {
		t.Errorf("attacks: %v", kinds)
	}
}

// TestAttack_RightPasswordsCount: the passwords that open an account are a
// part of the attack that tries them.
func TestAttack_RightPasswordsCount(t *testing.T) {
	c := config.Default().Intrusion
	for _, tc := range []struct {
		name, kind string
		binds      int
		password   func(i int) string
		ok         func(i int) bool
	}{
		{"one password, the first account opens", KindSpray, c.Spray.MinAccounts, func(int) string { return "same" }, func(i int) bool { return i == 0 }},
		{"one password, every tenth account opens", KindSpray, c.Spray.MinAccounts, func(int) string { return "same" }, func(i int) bool { return i%10 == 3 }},
		{"a list, every tenth pair is right", KindStuffing, c.Stuffing.MinPairs, func(i int) string { return fmt.Sprint("h", i) }, func(i int) bool { return i%10 == 0 }},
		{"a list, one pair of three is wrong", KindStuffing, c.Stuffing.MinPairs, func(i int) string { return fmt.Sprint("h", i) }, func(i int) bool { return i%3 != 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := stage38fStart
			kinds := map[string]int{}
			e := stage38fEngine(&now, Options{OnAttack: func(a Attack) { kinds[a.Kind]++ }})
			for i := range tc.binds {
				if kinds[tc.kind] != 0 {
					t.Fatalf("an attack after %d binds", i)
				}
				e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: fmt.Sprintf("u%d", i), PwHash: tc.password(i), OK: tc.ok(i)})
			}
			if kinds[tc.kind] != 1 {
				t.Errorf("attacks after %d binds: %v", tc.binds, kinds)
			}
		})
	}
	// People of one network, each with the right password of the own, and one
	// who mistyped: no password was tried on several accounts.
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	for i := range c.Stuffing.MinPairs - 2 {
		e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: fmt.Sprintf("u%d", i), PwHash: fmt.Sprint("h", i), OK: true})
	}
	e.Bind(BindObs{Profile: "app", IP: stage38fIP, Account: "u0", PwHash: "typo"})
	if got := e.Attacks(); len(got) != 0 {
		t.Errorf("attacks: %+v", got)
	}
}
