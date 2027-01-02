// Package vault keeps ALDAP's own passwords (SPEC §18) and the 2FA
// secrets of accounts (SPEC §19) in the store: argon2id hashes with a
// bound on concurrent computations, the password policy with its values
// from the store, the links for setting a password and the codes of
// applications. The password of the directory is never given to this
// package: nothing here can store it.
//
// Records are keyed by the account key (objectGUID, else the canonical
// DN), like the ALDAP blocks: an account has one password in every
// profile.
package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
	"aldap/internal/totp"
)

// Store is what the vault needs from internal/store.
type Store interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
	Keys(bucket string) ([]string, error)
	MAC(label string, parts ...[]byte) ([]byte, error)
}

// Account names a directory account for the vault.
type Account struct {
	// Key is the account key (dirstate.AccountKey).
	Key string
	// Name is the name for events and people (sAMAccountName, uid).
	Name string
	// Names are the user's names a password must not contain
	// (deny_username): the account name and the UPN or mail.
	Names []string
	// Mail is the mail address where Names do not have it: the password
	// must not contain the words of its domain (deny_org_words).
	Mail string
}

// Config is the configuration of the vault ([vault.*]).
type Config struct {
	Hash        Params
	MaxParallel int
	// Policy holds the values of [vault.policy]; the store may override
	// each of them.
	Policy Policy
	// Breached is the list of breached passwords (nil = breached_check =
	// "off").
	Breached *Breached
	// OrgWords collects the words of the organization from the settings
	// in force (deny_org_words, SPEC §42.13); nil = none.
	OrgWords func() []OrgWord
	// CodeTolerance is [totp] tolerance: how many 30-second steps before and
	// after the current one a 2FA code is accepted for (SPEC §43.2).
	CodeTolerance int
	// LinkTTL and LinkMaxAttempts are [vault.link].
	LinkTTL         time.Duration
	LinkMaxAttempts int
	// Page holds the settings of the user page from the configuration
	// ([vault.generator], [web.portal]); the store may override each.
	Page Page
	// Applies names the values kept in the store that apply.
	Applies Applies
}

// Applies reports whether the value the store keeps for a key of the
// configuration applies (config.ConsoleDecides, SPEC §32.11); nil: none
// does. A value that does not apply stays in the store.
type Applies func(key string) bool

// AllApply is Applies with every value of the store in force.
func AllApply() Applies { return func(string) bool { return true } }

// has reports whether the value of key applies.
func (a Applies) has(key string) bool { return a != nil && a(key) }

// KeyLinkTTL is the key of the lifetime of links.
const KeyLinkTTL = "vault.link.ttl"

// TransitionKey is the key of the end of the transition period of a
// profile.
func TransitionKey(profile string) string { return "profile." + profile + ".transition_until" }

// PolicyKey is the key of a field of PolicyOverride by its JSON name.
func PolicyKey(field string) string { return "vault.policy." + strings.TrimSuffix(field, "_s") }

// PageKey is the key of a field of PageOverride by its JSON name; "" for
// the table of the generator, whose fields are keys (GeneratorKey).
func PageKey(field string) string {
	switch field {
	case "generator":
		return ""
	case "subtitle_uk", "subtitle_en":
		return "web.portal.subtitle." + strings.TrimPrefix(field, "subtitle_")
	case "username_hint_uk", "username_hint_en":
		return config.KeyUsernameHintText + "." + strings.TrimPrefix(field, "username_hint_")
	}
	return "web.portal." + field
}

// GeneratorKey is the key of a field of GeneratorOverride by its JSON name.
func GeneratorKey(field string) string { return "vault.generator." + field }

// dropOthers sets the fields of the override o points to whose key applies
// does not name to nil; key turns the JSON name of a field into its key.
func dropOthers(o any, key func(field string) string, applies Applies) {
	v := reflect.ValueOf(o).Elem()
	for i := range v.NumField() {
		name, _, _ := strings.Cut(v.Type().Field(i).Tag.Get("json"), ",")
		if f := v.Field(i); f.Kind() == reflect.Pointer && !applies.has(key(name)) {
			f.SetZero()
		}
	}
}

// Bounds of [vault.link] (SPEC §18.5).
const (
	MinLinkTTL         = 5 * time.Minute
	MaxLinkTTL         = 72 * time.Hour
	MaxLinkMaxAttempts = 20
)

// Validate checks the configuration.
func (c Config) Validate() error {
	if err := c.Hash.Validate(); err != nil {
		return fmt.Errorf("hash: %w", err)
	}
	if c.MaxParallel < 1 || c.MaxParallel > MaxParallel {
		return fmt.Errorf("hash: max_parallel must be 1-%d", MaxParallel)
	}
	if c.CodeTolerance < 0 || c.CodeTolerance > totp.MaxTolerance {
		return fmt.Errorf("the tolerance of 2FA codes must be 0-%d", totp.MaxTolerance)
	}
	if err := c.Policy.Validate(); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if c.LinkTTL < MinLinkTTL || c.LinkTTL > MaxLinkTTL {
		return fmt.Errorf("link: ttl must be %s-%s", MinLinkTTL, MaxLinkTTL)
	}
	if c.LinkMaxAttempts < 1 || c.LinkMaxAttempts > MaxLinkMaxAttempts {
		return fmt.Errorf("link: max_attempts must be 1-%d", MaxLinkMaxAttempts)
	}
	return nil
}

// Options configure a Vault.
type Options struct {
	Store  Store
	Events events.Sink
	Logger *slog.Logger
	Now    func() time.Time
	// Changed is told of every secret of an account that was set or
	// removed (Secret*), and by whom; "" is the service itself. It is
	// called with no lock of the vault held, after the change is stored.
	Changed func(a Account, secret, by string)
	// LinkUsed is told of every account that used a link, for any purpose.
	LinkUsed func(key string)
}

// The secrets Options.Changed names.
const (
	SecretPassword        = "password"
	SecretTOTP            = "totp"
	SecretAppPassword     = "app_password"
	SecretConsolePassword = "console_password"
)

// tell reports a change of a secret that *err says took place. A caller
// defers it before it takes the locks of the account.
func (v *Vault) tell(a Account, secret, by string, err *error) {
	if *err == nil && v.onChange != nil {
		v.onChange(a, secret, by)
	}
}

// Sentinel errors, matched with errors.Is.
var (
	// ErrNotFound reports a record that does not exist (no password, no
	// link, no 2FA).
	ErrNotFound = errors.New("vault: not found")
	// ErrLink is the one answer to every wrong pair of name and code
	// (SPEC §18.5): unknown account, no link, wrong code, wrong purpose,
	// expired or revoked.
	ErrLink = errors.New("vault: the name or the code is not valid")
	// ErrCode reports a 2FA code that does not confirm a secret.
	ErrCode = errors.New("vault: the code is not valid")
	// ErrCodeNeighbor is ErrCode for the right code of the step before or
	// after the current one (CodeNeighbor).
	ErrCodeNeighbor = fmt.Errorf("%w now: it belongs to the 30 seconds before or after", ErrCode)
	// ErrHasPassword reports a first own password (ViaSelfEnroll) for an
	// account that already has one.
	ErrHasPassword = errors.New("vault: the account already has an Insigno password")
	// ErrOtherPassword reports that the password to replace is not the one
	// in force.
	ErrOtherPassword = errors.New("vault: another password was set meanwhile")
)

// Vault is the own-password service. It is safe for concurrent use.
type Vault struct {
	st  Store
	ev  events.Sink
	log *slog.Logger
	now func() time.Time
	h   *hasher
	// onChange is Options.Changed.
	onChange func(a Account, secret, by string)

	cfg atomic.Pointer[Config]

	// links serializes the changes of the links of an account (one
	// redemption at a time), passwords those of its password records,
	// totpMu the read-check-write of a 2FA step. A path that holds more
	// than one takes them in this order, for one account at a time: links,
	// passwords, totpMu.
	links     accountLocks
	passwords accountLocks
	totpMu    sync.Mutex

	// setMu guards the cached settings of the store (policy override,
	// transition dates); loaded on first use after the store opens.
	setMu    sync.Mutex
	settings *settings

	reuse reuseCache

	// appTouch bounds the writes of the last sign-in with the passwords
	// of applications (TouchApp).
	appTouch appTouches

	// nt is the group of [vault.nt_hash] and its members (SPEC §26.5).
	nt atomic.Pointer[ntState]
	// ntMu is held for reading from the look at nt until the record with
	// the NT hash is written, so PruneNT after SetNT sees that record.
	ntMu sync.RWMutex

	// imported is how long the imported hashes take that the placeholder
	// does not cover (importedtime.go).
	imported importedTimes

	// scanMu guards scanned: whether the costs of the stored hashes were
	// read since the start or the last Configure (learnCosts), and
	// scannedAt, when they were last read. written reports a hash written
	// since that read: a recomputed hash may leave no stored hash with the
	// costs of the placeholder.
	scanMu    sync.Mutex
	scanned   bool
	scannedAt time.Time
	written   atomic.Bool

	// linkUsed is Options.LinkUsed.
	linkUsed func(key string)

	// sleep waits d or until ctx ends; tests replace it.
	sleep func(ctx context.Context, d time.Duration)
}

// rescanEvery bounds how often the costs of the stored hashes are read
// again after a hash was written: one read of the bucket a minute at most.
const rescanEvery = time.Minute

// New returns a vault over the store with the given configuration.
func New(o Options, c Config) (*Vault, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	h, err := newHasher(c.Hash, c.MaxParallel)
	if err != nil {
		return nil, err
	}
	v := &Vault{st: o.Store, ev: o.Events, log: o.Logger, now: o.Now, onChange: o.Changed, linkUsed: o.LinkUsed, h: h, sleep: sleepCtx, appTouch: appTouches{written: map[string]time.Time{}}}
	if v.ev == nil {
		v.ev = events.Discard
	}
	if v.log == nil {
		v.log = slog.Default()
	}
	if v.now == nil {
		v.now = time.Now
	}
	if err := v.reuse.init(); err != nil {
		return nil, err
	}
	v.cfg.Store(&c)
	return v, nil
}

// Configure applies a reloaded configuration. Hashes in progress finish
// with the costs they started with.
func (v *Vault) Configure(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	v.scanMu.Lock()
	err := v.h.configure(c.Hash, c.MaxParallel)
	if err == nil {
		v.scanned = false
	}
	v.scanMu.Unlock()
	if err != nil {
		return err
	}
	v.cfg.Store(&c)
	return nil
}

func (v *Vault) config() *Config { return v.cfg.Load() }

// storeErr maps the errors of the store.
func storeErr(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotFound
	}
	return err
}

// Outcome is the result of a password check.
type Outcome int

// Outcomes of Check.
const (
	// Wrong: the account has a password and this is not it.
	Wrong Outcome = iota
	// OK: the password is the account's.
	OK
	// NoPassword: the account has no own password; nothing was computed.
	NoPassword
)

// Dummy spends one hash computation on password (SPEC §18.1): what a
// refusal without a hash to compare costs, so that it takes as long as a
// wrong password.
func (v *Vault) Dummy(ctx context.Context, password []byte) error {
	start := time.Now()
	v.learnCosts()
	if err := v.h.dummy(ctx, password); err != nil {
		return err
	}
	v.waitImported(ctx, start, len(password))
	return nil
}

// DummyCost is how long a placeholder hash (Dummy) takes on average for a
// password of n bytes, the wait for a slot included: what a refusal that
// computes no hash waits to take as long as one that does (SPEC §18.1). 0
// until one was computed.
func (v *Vault) DummyCost(n int) time.Duration {
	d := v.h.dummyCost()
	if d == 0 {
		return 0
	}
	return max(d, v.importedLongest(n))
}

// learnCosts reads the costs of the stored hashes after the start and
// after every Configure, so that Dummy costs as much as a wrong password
// for the slowest of them, and again at most every rescanEvery while
// hashes are written: once the slow hashes were recomputed at sign-in,
// the placeholder comes down to the slowest hash left, without a reload
// (SPEC §18.1). A locked store is read at a later call; a read that fails
// otherwise only raises the costs and is retried after the next write.
func (v *Vault) learnCosts() {
	v.scanMu.Lock()
	defer v.scanMu.Unlock()
	if v.scanned && (!v.written.Load() || v.now().Sub(v.scannedAt) < rescanEvery) {
		return
	}
	wasWritten := v.written.Swap(false)
	var slowest Params
	waited := map[importedKind]uint64{}
	var err error
	note := func(hash string) {
		p, c, computed := v.hashCosts(hash)
		switch {
		case computed && p.work() > slowest.work():
			slowest = p
		case !computed && c.n > 0:
			waited[c.importedKind] = max(waited[c.importedKind], c.n)
		}
	}
	for _, b := range []string{store.BucketPasswords, store.BucketConsolePasswords, store.BucketAppPasswords} {
		if err = v.st.ForEach(b, func(_ string, raw []byte) error {
			var r struct {
				Hash     string `json:"hash"`
				Profiles map[string]struct {
					Hash string `json:"hash"`
				} `json:"profiles"`
			}
			if json.Unmarshal(raw, &r) == nil {
				note(r.Hash)
				for _, p := range r.Profiles {
					note(p.Hash)
				}
			}
			return nil
		}); err != nil {
			break
		}
	}
	switch {
	case errors.Is(err, store.ErrLocked):
		if wasWritten {
			v.written.Store(true)
		}
		return
	case err != nil:
		v.log.Warn("costs of the stored password hashes not read", "err", err)
		v.h.learn(slowest)
		v.imported.raise(waited)
	default:
		v.h.setStored(slowest)
		v.imported.set(waited)
	}
	v.scanned, v.scannedAt = true, v.now()
}

// hashCosts returns the costs of a stored hash. The placeholder computes
// the argon2 costs p of an own hash, a console one or an imported argon2
// one within the limits (computed); the time of the other imported hashes,
// of cost c, is waited for.
func (v *Vault) hashCosts(stored string) (p Params, c importedCost, computed bool) {
	if !strings.HasPrefix(stored, "{") {
		p, _, _, err := decodePHC(stored)
		return p, importedCost{}, err == nil
	}
	_, l, err := parseImported(stored)
	if err != nil {
		return Params{}, importedCost{}, false
	}
	if l.kind == kindArgon2 && v.importedWithin(l) == nil {
		return l.params, importedCost{}, true
	}
	c, _ = l.importedCostOf()
	return Params{}, c, false
}

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// SetBreached replaces the list of breached passwords in force; the rest
// of the configuration stays. The lists downloaded by link change while
// the core runs (SPEC §31.8).
func (v *Vault) SetBreached(b *Breached) {
	for {
		cur := v.cfg.Load()
		next := *cur
		next.Breached = b
		if v.cfg.CompareAndSwap(cur, &next) {
			return
		}
	}
}

// BreachedLen is the number of entries of the list of breached passwords
// in force.
func (v *Vault) BreachedLen() int {
	if b := v.config().Breached; b != nil {
		return b.Len()
	}
	return 0
}
