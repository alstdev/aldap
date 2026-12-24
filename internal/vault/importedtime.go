package vault

// This file: how long a check of the stored imported hashes takes (SPEC
// §18.1, §26.3). bcrypt and SHA-crypt have costs of their own, and one may
// take longer than the placeholder. Every wrong password then takes as
// long as the slowest of them: it waits the rest and computes nothing
// more, so an unknown name costs the machine no more than before.

import (
	"context"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// importedKind is a kind of imported hashes whose time is waited for.
type importedKind struct {
	kind   legacyKind
	sha512 bool
}

// importedCost is the cost of an imported hash within its kind: the cost
// of bcrypt, the rounds of SHA-crypt, the work of an argon2 hash above the
// limits (importedWithin).
type importedCost struct {
	importedKind
	n uint64
}

// The measured share of a hash: small enough to take a few milliseconds.
const (
	unitBcryptCost     = 8
	unitShaCryptRounds = shaCryptDefaultRounds
	// unitPassword is the password length the times are kept for.
	unitPassword = 8
)

// importedTimes knows the slowest stored hash of each kind and how long
// its check takes here: estimated from a measured share of it, then the
// average of the checks that were made.
type importedTimes struct {
	mu      sync.Mutex
	slowest map[importedKind]uint64
	units   map[importedKind]time.Duration
	seen    map[importedCost]time.Duration
}

// importedCostOf returns the cost of an imported hash whose time is
// waited for; ok is false for a hash the placeholder covers (hashCosts)
// and for a salted SHA, which takes no time.
func (l legacyHash) importedCostOf() (importedCost, bool) {
	switch l.kind {
	case kindBcrypt:
		cost, err := bcrypt.Cost(l.raw)
		return importedCost{importedKind{kind: kindBcrypt}, uint64(max(cost, 0))}, err == nil
	case kindShaCrypt:
		return importedCost{importedKind{kind: kindShaCrypt, sha512: l.sha512}, uint64(max(l.rounds, 0))}, true
	case kindArgon2:
		return importedCost{importedKind{kind: kindArgon2}, l.params.work()}, true
	case kindSSHA:
	}
	return importedCost{}, false
}

// set replaces the slowest stored costs with those of a complete scan;
// raise only adds slower ones (a scan that stopped before the end).
func (t *importedTimes) set(costs map[importedKind]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.slowest = costs
}

func (t *importedTimes) raise(costs map[importedKind]uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.slowest == nil {
		t.slowest = map[importedKind]uint64{}
	}
	for k, n := range costs {
		t.slowest[k] = max(t.slowest[k], n)
	}
}

// note folds the time of one check of a password of n bytes into the
// average of its costs, as noteDummy does for the placeholder.
func (t *importedTimes) note(c importedCost, n int, d time.Duration) {
	d = time.Duration(float64(d) / c.lengthFactor(n))
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = map[importedCost]time.Duration{}
	}
	if old := t.seen[c]; old > 0 {
		d = old + (d-old)/4
	}
	t.seen[c] = d
}

// longest is how long a check of a password of n bytes takes for the
// slowest stored hash; 0 without one. argonWork is the time of one unit of
// argon2 work, 0 when it is not known yet.
func (t *importedTimes) longest(n int, argonWork float64) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	var d time.Duration
	for k, most := range t.slowest {
		c := importedCost{k, most}
		base, ok := t.seen[c]
		if !ok {
			base = t.estimate(c, argonWork)
		}
		d = max(d, time.Duration(float64(base)*c.lengthFactor(n)))
	}
	return d
}

// estimate scales the measured share of a hash to the whole. mu is held.
func (t *importedTimes) estimate(c importedCost, argonWork float64) time.Duration {
	if c.kind == kindArgon2 {
		return time.Duration(argonWork * float64(c.n))
	}
	unit, ok := t.units[c.importedKind]
	if !ok {
		unit = c.measure()
		if t.units == nil {
			t.units = map[importedKind]time.Duration{}
		}
		t.units[c.importedKind] = unit
	}
	if c.kind == kindBcrypt {
		return time.Duration(float64(unit) * float64(uint64(1)<<min(c.n, 31)) / (1 << unitBcryptCost))
	}
	return time.Duration(float64(unit) * float64(c.n) / unitShaCryptRounds)
}

// measure takes the time of the share of a hash of the kind: the fastest
// of three.
func (k importedKind) measure() time.Duration {
	password := make([]byte, unitPassword)
	var fastest time.Duration
	for i := range 3 {
		start := time.Now()
		if k.kind == kindBcrypt {
			if _, err := bcrypt.GenerateFromPassword(password, unitBcryptCost); err != nil {
				return fastest // not for this cost and length
			}
		} else {
			shaCrypt(k.sha512, password, make([]byte, shaCryptMaxSalt), unitShaCryptRounds)
		}
		if d := time.Since(start); i == 0 || d < fastest {
			fastest = d
		}
	}
	return fastest
}

// lengthFactor is how much longer the check of a password of n bytes takes
// than that of unitPassword bytes: SHA-crypt hashes the password again in
// every round.
func (c importedCost) lengthFactor(n int) float64 {
	if c.kind != kindShaCrypt {
		return 1
	}
	return float64(shaCryptBlocks(c.sha512, min(n, maxShaCryptPassword))) / float64(shaCryptBlocks(c.sha512, unitPassword))
}

// shaCryptBlocks counts the blocks SHA-crypt hashes in 42 rounds, after
// which its order repeats, for a password of n bytes and the longest salt.
func shaCryptBlocks(sha512 bool, n int) int {
	digest, block, padding := 32, 64, 9
	if sha512 {
		digest, block, padding = 64, 128, 17
	}
	blocks := 0
	for i := range 42 {
		size := digest + n + padding
		if i%3 != 0 {
			size += shaCryptMaxSalt
		}
		if i%7 != 0 {
			size += n
		}
		blocks += (size + block - 1) / block
	}
	return blocks
}

// importedLongest is how long a check of a password of n bytes takes for
// the slowest imported hash the placeholder does not cover.
func (v *Vault) importedLongest(n int) time.Duration {
	perWork := 0.0
	if d := v.h.dummyCost(); d > 0 {
		perWork = float64(d) / float64(max(v.h.placeholder().work(), 1))
	}
	return v.imported.longest(n, perWork)
}

// waitImported waits until a check that began at start has taken as long
// as that of the slowest imported hash.
func (v *Vault) waitImported(ctx context.Context, start time.Time, n int) {
	if wait := v.importedLongest(n) - time.Since(start); wait > 0 {
		v.sleep(ctx, wait)
	}
}
