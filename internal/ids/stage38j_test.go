package ids

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"aldap/internal/config"
)

// newAddress is one the floods of these tests do not use.
const newAddress = "198.51.100.7"

func attackKinds(e *Engine) map[string]bool {
	out := map[string]bool{}
	for _, a := range e.Attacks() {
		out[a.Kind] = true
	}
	return out
}

// floods fill the common bound of the history in three ways: with addresses
// of an attack, with addresses that take part in none, and with both, more of
// them than an attack names.
func floods() []struct {
	name string
	bind func(i int) BindObs
	n    int
} {
	need := config.Default().Intrusion.Spray.MinAccounts
	return []struct {
		name string
		bind func(i int) BindObs
		n    int
	}{
		{"addresses of an attack", func(i int) BindObs {
			return BindObs{Profile: "app", IP: fmt.Sprintf("2001:db8::%x", i/need), Account: fmt.Sprintf("u%d", i%need), PwHash: "flood"}
		}, 2 * maxKept},
		{"addresses of no attack", func(i int) BindObs {
			return BindObs{Profile: "app", IP: fmt.Sprintf("2001:db8::%x", i/(need-1)), Account: fmt.Sprintf("u%d", i%(need-1)), PwHash: "flood"}
		}, 2 * maxKept},
		{"addresses with a long history of one account", func(i int) BindObs {
			return BindObs{Profile: "app", IP: fmt.Sprintf("2001:db8::%x", i%800), Account: "alice.adams", PwHash: "flood"}
		}, 3 * maxKept},
		{"more addresses than an attack names", func(i int) BindObs {
			return BindObs{Profile: "app", IP: fmt.Sprintf("2001:db8::%x", i/need%(3*maxAttackIPs)), Account: fmt.Sprintf("u%d", i%need), PwHash: "flood"}
		}, 4 * maxKept},
	}
}

// TestFlood_NewAddressIsSeen: whatever fills the common bound of the history,
// an attack of a new address is told as before, while the flood goes on too,
// and what all addresses keep stays within the bound.
func TestFlood_NewAddressIsSeen(t *testing.T) {
	t.Parallel()
	for _, f := range floods() {
		for _, during := range []int{0, 100} {
			t.Run(fmt.Sprintf("%s, %d binds between", f.name, during), func(t *testing.T) {
				t.Parallel()
				now := stage38fStart
				e := stage38fEngine(&now, Options{})
				sent := 0
				flood := func(n int) {
					for range n {
						e.Bind(f.bind(sent))
						sent++
						if e.kept > maxKept {
							t.Fatalf("%d attempts and names are kept", e.kept)
						}
					}
				}
				flood(f.n)
				if e.keptOf() != e.kept || e.kept < maxKept/2 {
					t.Fatalf("kept %d, counted %d", e.kept, e.keptOf())
				}
				before := attackKinds(e)
				// A list from one new address: another kind than that of the flood.
				if before[KindStuffing] {
					t.Fatal("the flood counts as stuffing")
				}
				n := e.cfg.Stuffing.MinPairs
				for i := range n {
					now = now.Add(time.Second)
					flood(during)
					e.Bind(BindObs{Profile: "app", IP: newAddress, Account: fmt.Sprintf("v%d", i), PwHash: fmt.Sprint("list", i)})
				}
				if s := e.sources[newAddress]; s == nil || len(s.attempts) != n {
					t.Errorf("the new address keeps %+v of its %d attempts", s, n)
				}
				if !attackKinds(e)[KindStuffing] {
					t.Errorf("the list of a new address is not told: %v", attackKinds(e))
				}
			})
		}
	}
}

// TestFlood_AttackGoesOn: an address of an attack that gave its history up is
// named by it as before, and the attack ends only after it stops.
func TestFlood_AttackGoesOn(t *testing.T) {
	now := stage38fStart
	var ended []string
	e := stage38fEngine(&now, Options{OnAttackEnd: func(a Attack) { ended = append(ended, a.Kind) }})
	for i := range e.cfg.Spray.MinAccounts {
		e.Bind(BindObs{Profile: "app", IP: newAddress, Account: fmt.Sprintf("u%d", i), PwHash: "same"})
	}
	now = now.Add(time.Second)
	flood := floods()[0]
	for i := range flood.n {
		e.Bind(flood.bind(i))
	}
	if s := e.sources[newAddress]; s == nil || s.size() != 0 {
		t.Fatalf("the oldest address of the attack keeps %+v", s)
	}
	if a := e.Attacks(); len(a) == 0 || !slices.Contains(a[len(a)-1].IPs, newAddress) {
		t.Fatal("the attack does not name the address any more")
	}
	quiet := e.cfg.QuietPeriod.D()
	for range 5 {
		now = now.Add(quiet - time.Minute)
		e.Bind(BindObs{Profile: "app", IP: newAddress, Account: "u0", PwHash: "same"})
		e.Tick()
		if !attackKinds(e)[KindSpray] {
			t.Fatal("the attack ended while it went on")
		}
	}
	now = now.Add(quiet)
	e.Tick()
	if len(e.Attacks()) != 0 || !slices.Contains(ended, KindSpray) {
		t.Errorf("after the quiet period: %v, ended %v", attackKinds(e), ended)
	}
}

// TestStuffing_Thresholds: the pairs of a window are an attack when there are
// enough of them and enough of them, by number and by share, are refused.
func TestStuffing_Thresholds(t *testing.T) {
	type set struct{ pairs, failures, percent int }
	std := set{20, 5, 30}
	for _, c := range []struct {
		name            string
		cfg             set
		right, wrong    int
		repeatRight     int
		sameRefusedPair bool
		attack          bool
	}{
		{name: "20 sign-ins and one mistyped", cfg: std, right: 20, wrong: 1},
		{name: "100 sign-ins and three mistyped", cfg: std, right: 100, wrong: 3},
		{name: "300 sign-ins and forty mistyped", cfg: std, right: 300, wrong: 40},
		{name: "every tenth pair is right", cfg: std, right: 2, wrong: 18, attack: true},
		{name: "all pairs refused", cfg: std, wrong: 20, attack: true},
		{name: "one pair fewer than min_pairs", cfg: std, right: 9, wrong: 10},
		{name: "the share exactly", cfg: std, right: 14, wrong: 6, attack: true},
		{name: "the share, one refused pair fewer", cfg: std, right: 15, wrong: 5},
		{name: "the share of many pairs exactly", cfg: std, right: 70, wrong: 30, attack: true},
		{name: "the share of many pairs, one right pair more", cfg: std, right: 71, wrong: 30},
		{name: "min_failures exactly", cfg: set{20, 7, 1}, right: 13, wrong: 7, attack: true},
		{name: "min_failures, one fewer", cfg: set{20, 7, 1}, right: 14, wrong: 6},
		{name: "a lower share is set", cfg: set{20, 5, 25}, right: 15, wrong: 5, attack: true},
		{name: "a higher share is set", cfg: set{20, 5, 91}, right: 2, wrong: 18},
		{name: "a higher number is set", cfg: set{20, 19, 30}, right: 2, wrong: 18},
		{name: "every pair must be refused", cfg: set{20, 1, 100}, right: 1, wrong: 30},
		{name: "one refused pair is enough", cfg: set{20, 1, 1}, right: 20, wrong: 1, attack: true},
		{name: "one refused pair many times is one", cfg: std, right: 30, wrong: 20, sameRefusedPair: true},
		{name: "a right pair many times is one", cfg: std, right: 2, wrong: 18, repeatRight: 50, attack: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			now := stage38fStart
			e := stage38fEngine(&now, Options{})
			s := &e.cfg.Stuffing
			s.MinPairs, s.MinFailures, s.MinFailurePercent = c.cfg.pairs, c.cfg.failures, c.cfg.percent
			for i := range c.right {
				for range max(c.repeatRight, 1) {
					e.Bind(BindObs{Profile: "app", IP: newAddress, Account: fmt.Sprintf("r%d", i), PwHash: fmt.Sprint("own", i), OK: true})
				}
			}
			for i := range c.wrong {
				if c.sameRefusedPair {
					i = 0
				}
				e.Bind(BindObs{Profile: "app", IP: newAddress, Account: fmt.Sprintf("w%d", i), PwHash: fmt.Sprint("list", i)})
			}
			if got := attackKinds(e)[KindStuffing]; got != c.attack {
				t.Errorf("stuffing told: %v, want %v", got, c.attack)
			}
		})
	}
}

// TestStuffing_RefusedPairThatOpens: a pair that opens the account in the
// window is a right one, whatever refused it before.
func TestStuffing_RefusedPairThatOpens(t *testing.T) {
	now := stage38fStart
	e := stage38fEngine(&now, Options{})
	bind := func(i int, ok bool) {
		e.Bind(BindObs{Profile: "app", IP: newAddress, Account: fmt.Sprintf("u%d", i), PwHash: fmt.Sprint("own", i), OK: ok})
	}
	// The directory did not answer for a while: right passwords are refused.
	e.cfg.Spray.Enabled, e.cfg.Enumeration.Enabled = false, false
	for i := range e.cfg.Stuffing.MinPairs - 1 {
		bind(i, false)
	}
	for i := range e.cfg.Stuffing.MinPairs * 3 {
		bind(i, true)
	}
	bind(1000, false)
	if len(e.Attacks()) != 0 {
		t.Errorf("attacks: %v", attackKinds(e))
	}
}
