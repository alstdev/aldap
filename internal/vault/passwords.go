package vault

// This file: the password records (SPEC §18.3): check, set, history.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Ways a password is set (event data.via).
const (
	ViaLink       = "link"
	ViaSelfEnroll = "self_enroll"
	ViaChange     = "change"
)

// passwordRecord is the value of one account in the passwords bucket.
type passwordRecord struct {
	// Hash is the PHC string of the password in force.
	Hash string `json:"hash"`
	// History holds the hashes before it, newest first.
	History []string  `json:"history,omitempty"`
	Set     time.Time `json:"set"`
	Via     string    `json:"via,omitempty"`
}

func (v *Vault) password(key string) (*passwordRecord, error) {
	raw, err := v.st.Get(store.BucketPasswords, key)
	if err != nil {
		return nil, storeErr(err)
	}
	var r passwordRecord
	if err := json.Unmarshal(raw, &r); err != nil || r.Hash == "" {
		return nil, fmt.Errorf("vault: password record: %w", store.ErrCorrupted)
	}
	return &r, nil
}

func (v *Vault) putPassword(key string, r *passwordRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketPasswords, key, raw); err != nil {
		return err
	}
	v.written.Store(true)
	return nil
}

// Has reports whether the account has an own password.
func (v *Vault) Has(key string) (bool, error) {
	_, err := v.password(key)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNotFound):
		return false, nil
	}
	return false, err
}

// PasswordSetAt returns when the own password of the account was set.
func (v *Vault) PasswordSetAt(key string) (time.Time, bool, error) {
	r, err := v.password(key)
	if errors.Is(err, ErrNotFound) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return r.Set, true, nil
}

// PasswordKeys lists the keys of the accounts with an own password; it
// works while the store is locked.
func (v *Vault) PasswordKeys() (map[string]bool, error) {
	return v.keySet(store.BucketPasswords)
}

func (v *Vault) keySet(bucket string) (map[string]bool, error) {
	keys, err := v.st.Keys(bucket)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(keys))
	for _, k := range keys {
		out[k] = true
	}
	return out, nil
}

// Check compares password with the hash of the account in constant time
// (SPEC §18.1). For an account without a password it computes nothing
// and returns NoPassword: the caller decides between the transition
// period and a refusal (Dummy). A wrong password takes as long as the
// placeholder hash (equalize). A hash with older costs is recomputed
// after a match. ErrBusy: no hash slot became free.
func (v *Vault) Check(ctx context.Context, key string, password []byte) (Outcome, error) {
	start := time.Now()
	r, err := v.password(key)
	if errors.Is(err, ErrNotFound) {
		return NoPassword, nil
	}
	if err != nil {
		return Wrong, err
	}
	v.learnCosts()
	ok, stale, err := v.h.verify(ctx, r.Hash, password)
	if err != nil {
		return Wrong, err
	}
	if !ok {
		v.equalize(ctx, r.Hash, start)
		return Wrong, nil
	}
	if stale {
		v.rehash(ctx, key, r.Hash, password)
	}
	return OK, nil
}

// equalize makes a wrong password for a hash cheaper than the placeholder
// take as long as the placeholder (SPEC §18.1): after the costs were
// raised, every hash not yet recomputed is cheaper, and after they were
// lowered every recomputed one is; a faster refusal than that of an
// unknown name would tell the account exists. It waits, it computes
// nothing more, so a wrong password costs the machine no more than
// before. The wait is the average time of the placeholder; before the
// first one, the time of this check scaled by the costs (work).
func (v *Vault) equalize(ctx context.Context, hash string, start time.Time) {
	p, _, _, err := decodePHC(hash)
	if err != nil {
		return // verify read it
	}
	ph := v.h.placeholder()
	if p.work() >= ph.work() {
		return
	}
	elapsed := time.Since(start)
	target := v.h.dummyCost()
	if target == 0 {
		target = time.Duration(float64(elapsed) * float64(ph.work()) / float64(max(p.work(), 1)))
	}
	if wait := target - elapsed; wait > 0 {
		v.sleep(ctx, wait)
	}
}

// rehash replaces a hash with one under the current costs; the sign-in
// already succeeded, so a failure is only logged.
func (v *Vault) rehash(ctx context.Context, key, old string, password []byte) {
	fresh, err := v.h.hash(ctx, password)
	if err != nil {
		v.log.Warn("password hash not recomputed", "err", err)
		return
	}
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	r, err := v.password(key)
	if err != nil || r.Hash != old {
		return // changed meanwhile
	}
	r.Hash = fresh
	if err := v.putPassword(key, r); err != nil {
		v.log.Warn("password hash not recomputed", "err", err)
	}
}

// SetPassword gives the account a new own password: the policy, the
// breached list and the history are checked first (PolicyError names the
// broken rules). via is ViaLink, ViaSelfEnroll or ViaChange; ViaSelfEnroll
// is refused with ErrHasPassword when the account already has an own
// password. The event carries neither the password nor the hash.
func (v *Vault) SetPassword(ctx context.Context, a Account, password []byte, via string) error {
	return v.SetPasswordAfter(ctx, a, password, via, nil)
}

// pastHashes returns the hashes a new password of key must differ from:
// the one in force and the ones before it, at most history of them. A
// first own password (ViaSelfEnroll) for an account that has one is
// ErrHasPassword: checked under pwMu, so a self-enrolment whose caller saw
// no password does not replace one kept since (by a link, or by another
// self-enrolment). pwMu is held.
func (v *Vault) pastHashes(key, via string, history int) ([]string, error) {
	cur, err := v.password(key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	if via == ViaSelfEnroll && cur != nil {
		return nil, ErrHasPassword
	}
	var past []string
	if cur != nil {
		past = append([]string{cur.Hash}, cur.History...)
	}
	if len(past) > history {
		past = past[:history]
	}
	return past, nil
}

// SetPasswordAfter is SetPassword with a last check: confirm (when not
// nil) runs once the new password has passed every rule and before it is
// kept. When confirm fails its error is returned and nothing changes, so
// a 2FA code is used up only for a password that is accepted.
func (v *Vault) SetPasswordAfter(ctx context.Context, a Account, password []byte, via string, confirm func() error) error {
	if a.Key == "" {
		return errors.New("vault: account key is required")
	}
	switch via {
	case ViaLink, ViaSelfEnroll, ViaChange:
	default:
		return fmt.Errorf("vault: unknown way to set a password: %q", via)
	}
	pol, err := v.Policy()
	if err != nil {
		return err
	}
	c := v.config()
	rules := pol.Check(password, append([]string{a.Name}, a.Names...))
	if c.Breached.Contains(password) {
		rules = append(rules, RuleBreached)
	}
	if len(rules) > 0 {
		return &PolicyError{Rules: rules}
	}
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	past, err := v.pastHashes(a.Key, via, pol.History)
	if err != nil {
		return err
	}
	for _, h := range past {
		same, _, err := v.h.verify(ctx, h, password)
		if err != nil {
			return err
		}
		if same {
			return &PolicyError{Rules: []Rule{RuleHistory}}
		}
	}
	hash, err := v.h.hash(ctx, password)
	if err != nil {
		return err
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return err
		}
	}
	// The record keeps the hash in force and history-1 hashes before it:
	// together the last `history` passwords.
	if n := pol.History - 1; n < 0 {
		past = nil
	} else if len(past) > n {
		past = past[:n]
	}
	if err := v.putPassword(a.Key, &passwordRecord{Hash: hash, History: past, Set: v.now().UTC(), Via: via}); err != nil {
		return err
	}
	kind := events.PasswordSet
	if via == ViaChange {
		kind = events.PasswordChanged
	}
	v.ev.Emit(events.Event{Event: kind, Level: events.LevelLow, Account: a.Name, Data: map[string]any{"via": via}})
	return nil
}
