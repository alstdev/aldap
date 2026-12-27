package vault

// This file: the one 2FA secret of an account (SPEC §19.1, §32.1) and
// the codes of applications with their reuse window (SPEC §19.3).

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
	"aldap/internal/totp"
)

// Origins of a 2FA secret (SPEC §32.1).
const (
	// OriginLink: connected with a link from an administrator with the
	// role admin; the only origin the admin console accepts.
	OriginLink = "link"
	// OriginSelf: connected by the person on the user page.
	OriginSelf = "self"
	// OriginUserLink: connected with a link for connecting 2FA and the
	// password of the directory (SPEC §35.4). Not only the role admin
	// makes these links, so the admin console does not accept it.
	OriginUserLink = "user_link"
	// OriginWindow: connected by the person after a sign-in with the
	// password of the directory alone, while the window of [web.portal]
	// self_enroll_until was open (SPEC §35.4).
	OriginWindow = "window"
)

// totpRecord is the value of one account in the totp bucket: one secret
// for the console, the user page and the applications.
type totpRecord struct {
	Secret []byte `json:"secret"`
	// Last is the last step a code was accepted for (0 = none): a step is
	// used once, wherever it was sent.
	Last     uint64    `json:"last,omitempty"`
	Enrolled time.Time `json:"enrolled"`
	Origin   string    `json:"origin,omitempty"`
	// Merged: two secrets of the account became this one (SPEC §32.1);
	// the user page shows a notice until the person closes it.
	Merged bool `json:"merged,omitempty"`
}

// TOTPInfo describes the 2FA of an account without its secret.
type TOTPInfo struct {
	Origin   string
	Enrolled time.Time
	Merged   bool
}

func (v *Vault) totpRecord(key string) (*totpRecord, error) {
	raw, err := v.st.Get(store.BucketTOTP, key)
	if err != nil {
		return nil, storeErr(err)
	}
	var r totpRecord
	if err := json.Unmarshal(raw, &r); err != nil || len(r.Secret) == 0 {
		return nil, fmt.Errorf("vault: 2FA record: %w", store.ErrCorrupted)
	}
	return &r, nil
}

func (v *Vault) putTOTP(key string, r *totpRecord) error {
	raw, err := json.Marshal(r) //nolint:gosec // G117: the secret must be kept to check codes; the store seals the record before it is written
	if err != nil {
		return err
	}
	return v.st.Put(store.BucketTOTP, key, raw)
}

// TOTPEnrolled reports whether the account has 2FA connected.
func (v *Vault) TOTPEnrolled(key string) (bool, error) {
	_, err := v.totpRecord(key)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	}
	return false, err
}

// TOTPOf describes the 2FA of the account; ok is false without one.
func (v *Vault) TOTPOf(key string) (TOTPInfo, bool, error) {
	r, err := v.totpRecord(key)
	switch {
	case errors.Is(err, ErrNotFound):
		return TOTPInfo{}, false, nil
	case err != nil:
		return TOTPInfo{}, false, err
	}
	return TOTPInfo{Origin: r.Origin, Enrolled: r.Enrolled, Merged: r.Merged}, true, nil
}

// TOTPKeys lists the keys of the accounts with 2FA connected; it works
// while the store is locked.
func (v *Vault) TOTPKeys() (map[string]bool, error) {
	return v.keySet(store.BucketTOTP)
}

// TOTPOrigins returns the origin of the 2FA of every account that has
// one, by account key.
func (v *Vault) TOTPOrigins() (map[string]string, error) {
	out := map[string]string{}
	err := v.st.ForEach(store.BucketTOTP, func(key string, raw []byte) error {
		var r struct {
			Origin string `json:"origin"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("vault: 2FA record: %w", store.ErrCorrupted)
		}
		out[key] = r.Origin
		return nil
	})
	return out, storeErr(err)
}

func validOrigin(o string) bool {
	return o == OriginLink || o == OriginSelf || o == OriginUserLink || o == OriginWindow
}

// EnrollTOTP connects 2FA: the secret is kept once code confirms it
// (ErrCode or ErrCodeNeighbor otherwise). by names who did it: the account itself or an
// administrator; origin is one of the Origin values. A secret the account
// already has is replaced.
func (v *Vault) EnrollTOTP(a Account, secret []byte, code, by, origin string) (err error) {
	defer v.tell(a, SecretTOTP, by, &err)
	if a.Key == "" {
		return errors.New("vault: account key is required")
	}
	if len(secret) != totp.SecretBytes {
		return fmt.Errorf("vault: a 2FA secret is %d bytes", totp.SecretBytes)
	}
	if !validOrigin(origin) {
		return fmt.Errorf("vault: unknown 2FA origin %q", origin)
	}
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	step, state := v.verifyCode(secret, code, v.now(), 0)
	switch state {
	case CodeGood:
	case CodeNeighbor:
		return ErrCodeNeighbor
	default:
		return ErrCode
	}
	rec := &totpRecord{Secret: append([]byte(nil), secret...), Last: step, Enrolled: v.now().UTC(), Origin: origin}
	if err := v.putTOTP(a.Key, rec); err != nil {
		return err
	}
	v.reuse.drop(a.Key)
	v.ev.Emit(events.Event{Event: events.TOTPEnrolled, Level: events.LevelLow, Account: a.Name, Data: map[string]any{"by": by, "origin": origin}})
	return nil
}

// CloseMerged clears the notice of two secrets that became one; an
// account without 2FA is ErrNotFound.
func (v *Vault) CloseMerged(key string) error {
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	rec, err := v.totpRecord(key)
	if err != nil {
		return err
	}
	if !rec.Merged {
		return nil
	}
	rec.Merged = false
	return v.putTOTP(key, rec)
}

// ResetTOTP disconnects the 2FA of an account; ErrNotFound when it has
// none.
func (v *Vault) ResetTOTP(a Account, by string) (err error) {
	defer v.tell(a, SecretTOTP, by, &err)
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	data := map[string]any{"by": by}
	if r, err := v.totpRecord(a.Key); err == nil && r.Origin != "" {
		data["origin"] = r.Origin // how the 2FA that ends was connected (SPEC §35.6)
	}
	if err := v.st.Delete(store.BucketTOTP, a.Key); err != nil {
		return storeErr(err)
	}
	v.reuse.drop(a.Key)
	v.ev.Emit(events.Event{Event: events.TOTPReset, Level: events.LevelMedium, Account: a.Name, Data: data})
	return nil
}

// CheckTOTP checks a code of the account and marks its step as used
// (SPEC §19.1): CodeGood, CodeNeighbor or CodeWrong. An account without 2FA
// is ErrNotFound.
func (v *Vault) CheckTOTP(key, code string) (CodeState, error) {
	return v.CheckTOTPReuse(key, "", nil, code, 0)
}

// TOTPValid returns what CheckTOTP would find about the code now, without
// marking its step as used. An account without 2FA is ErrNotFound.
func (v *Vault) TOTPValid(key, code string) (CodeState, error) {
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	rec, err := v.totpRecord(key)
	if err != nil {
		return CodeWrong, err
	}
	_, state := v.verifyCode(rec.Secret, code, v.now(), rec.Last)
	return state, nil
}

// SecretCode checks the code of a secret that is not kept yet.
func (v *Vault) SecretCode(secret []byte, code string) CodeState {
	_, state := v.verifyCode(secret, code, v.now(), 0)
	return state
}

// verifyCode is totp.Verify with the tolerance in force; step is that of a
// good code.
func (v *Vault) verifyCode(secret []byte, code string, now time.Time, last uint64) (step uint64, state CodeState) {
	step, m := totp.Verify(secret, code, now, last, v.config().CodeTolerance)
	switch m {
	case totp.Accepted:
		return step, CodeGood
	case totp.Neighbor:
		return 0, CodeNeighbor
	default:
		return 0, CodeWrong
	}
}

// CodeState is what the vault found about a code.
type CodeState int

// What a code is (SPEC §35.2, §43.2): wrong, the right one of the step
// before or after the current one while the tolerance leaves it out
// (refused, but no failed attempt), of a step already used, or good for one
// sign-in.
const (
	CodeWrong CodeState = iota
	CodeNeighbor
	CodeUsed
	CodeGood
)

// LookTOTP looks at a code whose password the directory checks next (SPEC
// §35.2), without marking its step as used: UseTOTP does it with step once
// the directory accepted the password. A code of the last used step is
// CodeUsed however long ago that was, so an application that repeats a
// saved string is told from a wrong code. An account without 2FA is
// ErrNotFound.
func (v *Vault) LookTOTP(key, code string) (state CodeState, step uint64, err error) {
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	rec, err := v.totpRecord(key)
	if err != nil {
		return CodeWrong, 0, err
	}
	now := v.now()
	if step, state := v.verifyCode(rec.Secret, code, now, rec.Last); state != CodeWrong {
		return state, step, nil
	}
	_, unspent := v.verifyCode(rec.Secret, code, now, 0)
	last := rec.Last > 0 && subtle.ConstantTimeCompare([]byte(totp.Code(rec.Secret, rec.Last)), []byte(code)) == 1
	if unspent != CodeWrong || last {
		return CodeUsed, 0, nil
	}
	return CodeWrong, 0, nil
}

// UseTOTP marks the step LookTOTP returned as used; false when a sign-in
// used it, or a later one, meanwhile. An account whose 2FA was reset since
// is ErrNotFound.
func (v *Vault) UseTOTP(key string, step uint64) (bool, error) {
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	rec, err := v.totpRecord(key)
	if err != nil {
		return false, err
	}
	if step <= rec.Last {
		return false, nil
	}
	rec.Last = step
	if err := v.putTOTP(key, rec); err != nil {
		return false, err
	}
	return true, nil
}

// CheckTOTPReuse checks the code an application sent with the password
// (SPEC §19.3). With a window above zero the same string of password and
// code (bound), sent again from the same scope (the profile and the
// client address) within the window after it was accepted, is accepted
// again without a fresh code; only an HMAC of the string is kept, in
// memory. The states are those of CheckTOTP. An account without 2FA is
// ErrNotFound.
func (v *Vault) CheckTOTPReuse(key, scope string, bound []byte, code string, window time.Duration) (CodeState, error) {
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	rec, err := v.totpRecord(key)
	if err != nil {
		return CodeWrong, err
	}
	now := v.now()
	if window > 0 && v.reuse.seen(key, scope, rec.Secret, bound, now, window) {
		return CodeGood, nil
	}
	step, state := v.verifyCode(rec.Secret, code, now, rec.Last)
	if state != CodeGood {
		return state, nil
	}
	rec.Last = step
	if err := v.putTOTP(key, rec); err != nil {
		return CodeWrong, err
	}
	if window > 0 {
		v.reuse.remember(key, scope, rec.Secret, bound, now, now.Add(window))
	}
	return CodeGood, nil
}

// reuseCache remembers, per account and scope, the last accepted string
// of password and code as an HMAC under a key of this process.
type reuseCache struct {
	key []byte

	mu sync.Mutex
	m  map[string]map[string]reuseEntry // account key → scope → entry
	n  int
}

type reuseEntry struct {
	mac []byte
	at  time.Time // accepted
	exp time.Time
}

// reuseMaxEntries bounds the cache; beyond it the expired entries are
// dropped, then everything.
const reuseMaxEntries = 100000

func (c *reuseCache) init() error {
	c.key = make([]byte, 32)
	c.m = map[string]map[string]reuseEntry{}
	_, err := rand.Read(c.key)
	return err
}

// mac binds the string to the secret in force: a reset 2FA forgets it.
func (c *reuseCache) mac(secret, bound []byte) []byte {
	m := hmac.New(sha256.New, c.key)
	m.Write(secret)
	m.Write(bound)
	return m.Sum(nil)
}

// seen reports whether the string was accepted within the window: the
// shorter of the one of that acceptance and window, the one in force now,
// so that a shortened window applies at once.
func (c *reuseCache) seen(key, scope string, secret, bound []byte, now time.Time, window time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key][scope]
	if !ok {
		return false
	}
	if !now.Before(e.exp) || !now.Before(e.at.Add(window)) {
		c.remove(key, scope)
		return false
	}
	return hmac.Equal(e.mac, c.mac(secret, bound))
}

func (c *reuseCache) remember(key, scope string, secret, bound []byte, now, exp time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n >= reuseMaxEntries {
		c.sweep(now)
	}
	if c.m[key] == nil {
		c.m[key] = map[string]reuseEntry{}
	}
	if _, ok := c.m[key][scope]; !ok {
		c.n++
	}
	c.m[key][scope] = reuseEntry{mac: c.mac(secret, bound), at: now, exp: exp}
}

func (c *reuseCache) remove(key, scope string) {
	if _, ok := c.m[key][scope]; ok {
		delete(c.m[key], scope)
		c.n--
		if len(c.m[key]) == 0 {
			delete(c.m, key)
		}
	}
}

// ForgetCodes forgets the last codes of an account key: another person has
// the key now.
func (v *Vault) ForgetCodes(key string) { v.reuse.drop(key) }

func (c *reuseCache) drop(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n -= len(c.m[key])
	delete(c.m, key)
}

// sweep drops what expired before now; a cache still full is emptied
// (the cost is one fresh code per application).
func (c *reuseCache) sweep(now time.Time) {
	for k, scopes := range c.m {
		for s, e := range scopes {
			if !now.Before(e.exp) {
				delete(scopes, s)
				c.n--
			}
		}
		if len(scopes) == 0 {
			delete(c.m, k)
		}
	}
	if c.n >= reuseMaxEntries {
		c.m, c.n = map[string]map[string]reuseEntry{}, 0
	}
}
