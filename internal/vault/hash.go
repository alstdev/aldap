package vault

// This file: argon2id hashes in the PHC string format and the bound on
// concurrent computations (SPEC §18.1, §18.3).

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

// Params are the argon2id costs ([vault.hash]).
type Params struct {
	// Memory is the memory cost in KiB.
	Memory uint32
	// Time is the number of passes.
	Time uint32
	// Threads is the degree of parallelism.
	Threads uint8
}

// Floors and ceilings of the costs. The floors are those of SPEC §18.3;
// the ceilings bound what one stored hash can make the process spend.
const (
	MinMemoryKiB = 19 * 1024
	MinTime      = 2
	MinThreads   = 1
	MaxMemoryKiB = 1024 * 1024
	MaxTime      = 16
	MaxThreads   = 16
	// MaxParallel is the ceiling of vault.hash.max_parallel.
	MaxParallel = 64
)

// Sizes of a new hash.
const (
	saltBytes = 16
	keyBytes  = 32
)

// QueueTimeout is how long a hash computation waits for a free slot
// before the request is answered as busy.
const QueueTimeout = 5 * time.Second

// ErrBusy reports that no hash slot became free in time: the request was
// not checked. It is not a failed attempt of the account.
var ErrBusy = errors.New("vault: too many password checks in progress")

// errHashFormat reports a stored hash that is not a PHC string this
// package wrote; the text never carries the hash.
var errHashFormat = errors.New("vault: stored hash is not an argon2id PHC string")

// Validate checks the costs against the floors and ceilings.
func (p Params) Validate() error {
	switch {
	case p.Memory < MinMemoryKiB || p.Memory > MaxMemoryKiB:
		return fmt.Errorf("memory must be %d-%d KiB", MinMemoryKiB, MaxMemoryKiB)
	case p.Time < MinTime || p.Time > MaxTime:
		return fmt.Errorf("time must be %d-%d", MinTime, MaxTime)
	case p.Threads < MinThreads || p.Threads > MaxThreads:
		return fmt.Errorf("threads must be %d-%d", MinThreads, MaxThreads)
	}
	return nil
}

// hasher computes argon2id hashes, at most max at a time.
type hasher struct {
	wait time.Duration
	// dummySalt is the salt of the placeholder hash computed for accounts
	// without a hash (SPEC §18.1).
	dummySalt []byte

	mu  sync.RWMutex
	p   Params
	sem chan struct{}
	// stored holds the costs of the slowest stored hash learned since the
	// costs were last set (Vault.Dummy reads them from the store).
	stored Params
	// web bounds the computations of web calls (WebCall) to half of sem,
	// at least one, so that the binds of applications always keep the
	// rest (SPEC §20.2: sign-ins on the pages do not lock the sign-in to
	// applications).
	web chan struct{}

	// dummyNS is a running average of how long a placeholder hash takes,
	// the wait for a slot included, in nanoseconds; 0 until one finished.
	dummyNS atomic.Int64
	// derived counts the argon2id computations since the start: what the
	// tests of a constant number of computations read.
	derived atomic.Int64
}

// webCallKey marks the context of a call of a web page.
type webCallKey struct{}

// WebCall marks ctx as a call of the API for web containers: its password
// hashing takes at most half of the parallel computations.
func WebCall(ctx context.Context) context.Context {
	return context.WithValue(ctx, webCallKey{}, true)
}

// FromWeb reports whether ctx is marked by WebCall.
func FromWeb(ctx context.Context) bool {
	v, ok := ctx.Value(webCallKey{}).(bool)
	return ok && v
}

// webShare is the number of computations web calls may run at once.
func webShare(maxParallel int) int {
	return max(1, maxParallel/2)
}

func newHasher(p Params, maxParallel int) (*hasher, error) {
	h := &hasher{wait: QueueTimeout, dummySalt: make([]byte, saltBytes)}
	if _, err := rand.Read(h.dummySalt); err != nil {
		return nil, err
	}
	if err := h.configure(p, maxParallel); err != nil {
		return nil, err
	}
	return h, nil
}

// configure sets the costs of new hashes and the number of slots.
// Computations in progress finish on the slots they took.
func (h *hasher) configure(p Params, maxParallel int) error {
	if err := p.Validate(); err != nil {
		return err
	}
	if maxParallel < 1 || maxParallel > MaxParallel {
		return fmt.Errorf("max_parallel must be 1-%d", MaxParallel)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	before := h.placeholderLocked()
	h.p, h.stored = p, Params{}
	h.placeholderChanged(before)
	if cap(h.sem) != maxParallel {
		h.sem = make(chan struct{}, maxParallel)
		h.web = make(chan struct{}, webShare(maxParallel))
	}
	return nil
}

func (h *hasher) params() Params {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.p
}

// acquire takes a slot or fails with ErrBusy after the queue timeout or
// when ctx ends. A web call first takes a place in the web share, so it
// never holds more than that share of the slots. The returned function
// gives the slot back.
func (h *hasher) acquire(ctx context.Context) (func(), error) {
	h.mu.RLock()
	sem, web := h.sem, h.web
	h.mu.RUnlock()
	deadline := time.Now().Add(h.wait)
	if !FromWeb(ctx) {
		if err := take(ctx, sem, deadline); err != nil {
			return nil, err
		}
		return func() { <-sem }, nil
	}
	if err := take(ctx, web, deadline); err != nil {
		return nil, err
	}
	if err := take(ctx, sem, deadline); err != nil {
		<-web
		return nil, err
	}
	return func() { <-sem; <-web }, nil
}

// take puts a token into ch, waiting until deadline or the end of ctx.
func take(ctx context.Context, ch chan struct{}, deadline time.Time) error {
	select {
	case ch <- struct{}{}:
		return nil
	default:
	}
	t := time.NewTimer(time.Until(deadline))
	defer t.Stop()
	select {
	case ch <- struct{}{}:
		return nil
	case <-t.C:
		return ErrBusy
	case <-ctx.Done():
		return fmt.Errorf("%w: %w", ErrBusy, ctx.Err())
	}
}

// derive runs argon2id in a slot.
func (h *hasher) derive(ctx context.Context, password, salt []byte, p Params, n uint32) ([]byte, error) {
	release, err := h.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	h.derived.Add(1)
	return argon2.IDKey(password, salt, p.Time, p.Memory, p.Threads, n), nil
}

// hash returns the PHC string of password with a fresh salt and the
// current costs.
func (h *hasher) hash(ctx context.Context, password []byte) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	p := h.params()
	key, err := h.derive(ctx, password, salt, p, keyBytes)
	if err != nil {
		return "", err
	}
	return encodePHC(p, salt, key), nil
}

// verify compares password with a PHC string in constant time. stale
// reports a hash whose costs or sizes are not the current ones (SPEC
// §18.3: it is recomputed after a successful sign-in).
func (h *hasher) verify(ctx context.Context, phc string, password []byte) (ok, stale bool, err error) {
	p, salt, want, err := decodePHC(phc)
	if err != nil {
		return false, false, err
	}
	got, err := h.derive(ctx, password, salt, p, uint32(len(want))) //nolint:gosec // decodePHC bounds the length
	if err != nil {
		return false, false, err
	}
	ok = subtle.ConstantTimeCompare(got, want) == 1
	stale = p != h.params() || len(salt) != saltBytes || len(want) != keyBytes
	return ok, stale, nil
}

// placeholder returns the costs of the placeholder hash: the current
// costs, or those of the slowest stored hash when they take longer. A
// hash keeps its costs until its owner signs in, so after the costs are
// lowered a wrong password for it costs more than the current costs.
func (h *hasher) placeholder() Params {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.placeholderLocked()
}

// placeholderLocked is placeholder with mu held.
func (h *hasher) placeholderLocked() Params {
	if h.stored.work() > h.p.work() {
		return h.stored
	}
	return h.p
}

// placeholderChanged forgets the average time of the placeholder when its
// costs are no longer those of before: the average of other costs would
// make a refusal wait too long or too briefly. mu is held.
func (h *hasher) placeholderChanged(before Params) {
	if h.placeholderLocked() != before {
		h.dummyNS.Store(0)
	}
}

// dummy spends one hash computation on password with the costs of the
// placeholder and discards the result (SPEC §18.1: an unknown account
// costs as much as a wrong password).
func (h *hasher) dummy(ctx context.Context, password []byte) error {
	p := h.placeholder()
	start := time.Now()
	if _, err := h.derive(ctx, password, h.dummySalt, p, keyBytes); err != nil {
		return err
	}
	d := time.Since(start)
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.placeholderLocked() == p { // not a time of costs changed meanwhile
		h.noteDummy(d)
	}
	return nil
}

// noteDummy folds the time of one placeholder hash into the average: a
// quarter of the new sample, so that a change of the costs or the load
// shows within a few binds.
func (h *hasher) noteDummy(d time.Duration) {
	old := h.dummyNS.Load()
	if old == 0 {
		h.dummyNS.Store(int64(d))
		return
	}
	h.dummyNS.Store(old + (int64(d)-old)/4)
}

// dummyCost is the average time of a placeholder hash; 0 before the first.
func (h *hasher) dummyCost() time.Duration {
	return time.Duration(h.dummyNS.Load())
}

// learn notes the costs of a stored hash for dummy; it never lowers them
// (a scan that stopped before the end).
func (h *hasher) learn(p Params) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p.work() > h.stored.work() {
		before := h.placeholderLocked()
		h.stored = p
		h.placeholderChanged(before)
	}
}

// setStored replaces the costs of the slowest stored hash with those of a
// complete scan: lower ones once the slower hashes were recomputed.
func (h *hasher) setStored(p Params) {
	h.mu.Lock()
	defer h.mu.Unlock()
	before := h.placeholderLocked()
	h.stored = p
	h.placeholderChanged(before)
}

// work estimates the time of a computation with p: memory times passes,
// shared by the lanes.
func (p Params) work() uint64 {
	return p.passes() / uint64(max(p.Threads, 1))
}

// passes is what a computation with p takes of the processor, however many
// lanes share it: memory times passes.
func (p Params) passes() uint64 { return uint64(p.Memory) * uint64(p.Time) }

var b64 = base64.RawStdEncoding

// encodePHC renders $argon2id$v=19$m=…,t=…,p=…$salt$hash.
func encodePHC(p Params, salt, key []byte) string {
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version, p.Memory, p.Time, p.Threads, b64.EncodeToString(salt), b64.EncodeToString(key))
}

// decodePHC parses a string of encodePHC. Costs outside the ceilings are
// refused: a damaged record must not make one bind exhaust the memory.
func decodePHC(s string) (Params, []byte, []byte, error) {
	f := strings.Split(s, "$")
	if len(f) != 6 || f[0] != "" || f[1] != "argon2id" || f[2] != "v="+strconv.Itoa(argon2.Version) {
		return Params{}, nil, nil, errHashFormat
	}
	p, ok := decodeCosts(f[3])
	if !ok {
		return p, nil, nil, errHashFormat
	}
	salt, err := b64.DecodeString(f[4])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return p, nil, nil, errHashFormat
	}
	key, err := b64.DecodeString(f[5])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return p, nil, nil, errHashFormat
	}
	return p, salt, key, nil
}

// decodeCosts parses "m=…,t=…,p=…". A hash stored under weaker costs than
// today's floor is still verified (and recomputed after the sign-in); the
// ceilings hold.
func decodeCosts(s string) (Params, bool) {
	costs := strings.Split(s, ",")
	if len(costs) != 3 {
		return Params{}, false
	}
	m, okM := decodeCost(costs[0], "m=", MaxMemoryKiB)
	t, okT := decodeCost(costs[1], "t=", MaxTime)
	par, okP := decodeCost(costs[2], "p=", MaxThreads)
	if !okM || !okT || !okP || par > math.MaxUint8 || m < 8*par {
		return Params{}, false
	}
	return Params{Memory: m, Time: t, Threads: uint8(par)}, true
}

// decodeCost parses one "<prefix><number>" with a number from 1 to limit.
func decodeCost(s, prefix string, limit uint32) (uint32, bool) {
	v, ok := strings.CutPrefix(s, prefix)
	if !ok {
		return 0, false
	}
	x, err := strconv.ParseUint(v, 10, 32)
	if err != nil || x == 0 || x > uint64(limit) {
		return 0, false
	}
	return uint32(x), true
}
