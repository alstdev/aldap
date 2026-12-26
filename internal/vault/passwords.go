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
	// ViaLDAP is a change of the own password over LDAP (SPEC §26.4).
	ViaLDAP = "ldap"
)

// passwordRecord is the value of one account in the passwords bucket.
type passwordRecord struct {
	// Hash is the PHC string of the password in force.
	Hash string `json:"hash"`
	// History holds the hashes before it, newest first.
	History []string  `json:"history,omitempty"`
	Set     time.Time `json:"set"`
	Via     string    `json:"via,omitempty"`
	// Imported marks Hash as the hash of another directory, kept with
	// its scheme («{SSHA}…») until the first sign-in replaces it
	// (SPEC §26.3); Names are then the names the policy checks.
	Imported bool     `json:"imported,omitempty"`
	Names    []string `json:"names,omitempty"`
	// MustChange marks a password kept although it breaks the policy or
	// is breached: the user page asks for a new one.
	MustChange bool `json:"must_change,omitempty"`
	// NT is the NT hash of the password in force, hex, for a member of
	// the group of [vault.nt_hash] (SPEC §26.5).
	NT string `json:"nt,omitempty"`
	passwordFlags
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

// putOwn is putPassword for a record of a new own password: with the NT
// hash of password for a member of the group of [vault.nt_hash].
func (v *Vault) putOwn(key string, r *passwordRecord, password []byte) error {
	v.ntMu.RLock()
	defer v.ntMu.RUnlock()
	r.NT = v.ntOf(key, password)
	return v.putPassword(key, r)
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

// PasswordState is the own password of an account as the panel shows it:
// never the hash.
type PasswordState struct {
	Set time.Time
	// Via is how it was set (ViaLink, ViaCapture, ViaImport, ...).
	Via string
	// Imported: it is still the hash of another directory, replaced at
	// the first sign-in.
	Imported bool
	// MustChange: it breaks the policy or is breached, and the user page
	// asks for a new one.
	MustChange bool
	// Flags are the marks of SPEC §31.9: found in the breached list at a
	// sign-in, must be changed before anything else.
	Flags Flags
}

// PasswordStateOf returns the own password of the account; ok is false
// without one.
func (v *Vault) PasswordStateOf(key string) (PasswordState, bool, error) {
	r, err := v.password(key)
	if errors.Is(err, ErrNotFound) {
		return PasswordState{}, false, nil
	}
	if err != nil {
		return PasswordState{}, false, err
	}
	return PasswordState{Set: r.Set, Via: r.Via, Imported: r.Imported, MustChange: r.MustChange, Flags: r.public()}, true, nil
}

// MustChangeKeys lists the keys of the accounts whose password must be
// changed.
func (v *Vault) MustChangeKeys() (map[string]bool, error) {
	out := map[string]bool{}
	err := v.st.ForEach(store.BucketPasswords, func(key string, raw []byte) error {
		var r struct {
			MustChange bool `json:"must_change"`
		}
		if json.Unmarshal(raw, &r) == nil && r.MustChange {
			out[key] = true
		}
		return nil
	})
	return out, storeErr(err)
}

// PasswordKeys lists the keys of the accounts with an own password; it
// works while the store is locked.
func (v *Vault) PasswordKeys() (map[string]bool, error) {
	return v.keySet(store.BucketPasswords)
}

// RemovePassword deletes the own password of an account with its history
// and NT hash (SPEC §35.7): the person signs in to the user page with the
// password of the directory again. by names the administrator. ErrNotFound:
// there is none.
func (v *Vault) RemovePassword(a Account, by string) (err error) {
	defer v.tell(a, SecretPassword, by, &err)
	defer v.passwords.lock(a.Key)()
	if err := v.st.Delete(store.BucketPasswords, a.Key); err != nil {
		return storeErr(err)
	}
	v.written.Store(true)
	v.ev.Emit(events.Event{Event: events.PasswordRemoved, Level: events.LevelMedium, Account: a.Name, Data: map[string]any{"by": by}})
	return nil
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
	if r.Imported {
		return v.checkImported(ctx, key, r, password, start)
	}
	ok, stale, err := v.h.verify(ctx, r.Hash, password)
	if err != nil {
		return Wrong, err
	}
	if !ok {
		v.equalize(ctx, r.Hash, start, len(password))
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
// first one, the time of this check scaled by the costs (work). An
// imported hash slower than the placeholder is waited for as well. n is
// the length of the password.
func (v *Vault) equalize(ctx context.Context, hash string, start time.Time, n int) {
	p, _, _, err := decodePHC(hash)
	if err != nil {
		return // verify read it
	}
	elapsed := time.Since(start)
	target := v.importedLongest(n)
	if ph := v.h.placeholder(); p.work() < ph.work() {
		cost := v.h.dummyCost()
		if cost == 0 {
			cost = time.Duration(float64(elapsed) * float64(ph.work()) / float64(max(p.work(), 1)))
		}
		target = max(target, cost)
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
	unlock, ok := v.passwords.tryLock(key)
	if !ok {
		return // it is being changed; else the next sign-in does it
	}
	defer unlock()
	r, err := v.password(key)
	if err != nil || r.Hash != old || r.Imported {
		return // changed meanwhile
	}
	r.Hash = fresh
	if err := v.putPassword(key, r); err != nil {
		v.log.Warn("password hash not recomputed", "err", err)
	}
}

// SetPassword gives the account a new own password: the policy, the
// breached list and the history are checked first (PolicyError names the
// broken rules). via is ViaLink, ViaSelfEnroll, ViaChange or ViaLDAP; ViaSelfEnroll
// is refused with ErrHasPassword when the account already has an own
// password. The event carries neither the password nor the hash.
func (v *Vault) SetPassword(ctx context.Context, a Account, password []byte, via string) error {
	return v.SetPasswordAfter(ctx, a, password, via, nil)
}

// pastHashes returns the hashes a new password of key must differ from:
// the one in force and the ones before it, at most history of them. A
// first own password (ViaSelfEnroll) for an account that has one is
// ErrHasPassword: checked under the lock of the account, so a
// self-enrolment whose caller saw no password does not replace one kept
// since (by a link, or by another self-enrolment). The lock is held.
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

// notUsed refuses password as an own password when it is one of the past
// ones, the console password or the password of an application of the
// account. The lock of the account is held.
func (v *Vault) notUsed(ctx context.Context, key string, past []string, password []byte) error {
	for _, h := range past {
		same, err := v.sameAs(ctx, h, password)
		if err != nil {
			return err
		}
		if same {
			return &PolicyError{Rules: []Rule{RuleHistory}}
		}
	}
	same, err := v.sameAsConsole(ctx, key, password)
	if err != nil {
		return err
	}
	if same {
		return &PolicyError{Rules: []Rule{RuleOtherPassword}}
	}
	return v.notOfApp(ctx, key, password)
}

// SetPasswordAfter is SetPassword with a last check: confirm (when not
// nil) runs once the new password has passed every rule and before it is
// kept. When confirm fails its error is returned and nothing changes, so
// a 2FA code is used up only for a password that is accepted.
func (v *Vault) SetPasswordAfter(ctx context.Context, a Account, password []byte, via string, confirm func() error) error {
	_, err := v.setPassword(ctx, a, password, via, confirm)
	return err
}

// ReplacePassword is SetPassword for a caller that knows the password it
// replaces by the time it was set (PasswordSetAt): when another one is in
// force, nothing changes and the error is ErrOtherPassword. It returns when
// the new one was set.
func (v *Vault) ReplacePassword(ctx context.Context, a Account, password []byte, via string, known time.Time) (time.Time, error) {
	return v.setPassword(ctx, a, password, via, func() error {
		set, has, err := v.PasswordSetAt(a.Key)
		if err != nil {
			return err
		}
		if !has || !set.Equal(known) {
			return ErrOtherPassword
		}
		return nil
	})
}

// setPassword is SetPasswordAfter; it returns when the password was set.
func (v *Vault) setPassword(ctx context.Context, a Account, password []byte, via string, confirm func() error) (set time.Time, err error) {
	defer v.tell(a, SecretPassword, a.Name, &err)
	if a.Key == "" {
		return set, errors.New("vault: account key is required")
	}
	switch via {
	case ViaLink, ViaSelfEnroll, ViaChange, ViaLDAP:
	default:
		return set, fmt.Errorf("vault: unknown way to set a password: %q", via)
	}
	pol, err := v.Policy()
	if err != nil {
		return set, err
	}
	if err := v.checkNew(pol, pol.CheckOwn(password, append([]string{a.Name}, a.Names...)), a, password); err != nil {
		return set, err
	}
	defer v.passwords.lock(a.Key)()
	past, err := v.pastHashes(a.Key, via, pol.History)
	if err != nil {
		return set, err
	}
	if err := v.notUsed(ctx, a.Key, past, password); err != nil {
		return set, err
	}
	hash, err := v.h.hash(ctx, password)
	if err != nil {
		return set, err
	}
	if confirm != nil {
		if err := confirm(); err != nil {
			return set, err
		}
	}
	// The record keeps the hash in force and history-1 hashes before it:
	// together the last `history` passwords.
	if n := pol.History - 1; n < 0 {
		past = nil
	} else if len(past) > n {
		past = past[:n]
	}
	set = v.now().UTC()
	if cur, has, err := v.PasswordSetAt(a.Key); err == nil && has && set.Equal(cur) {
		set = set.Add(1) // the time tells the passwords apart
	}
	if err := v.putOwn(a.Key, &passwordRecord{Hash: hash, History: past, Set: set, Via: via}, password); err != nil {
		return set, err
	}
	kind := events.PasswordSet
	if via == ViaChange || via == ViaLDAP {
		kind = events.PasswordChanged
	}
	v.ev.Emit(events.Event{Event: kind, Level: events.LevelLow, Account: a.Name, Data: map[string]any{"via": via}})
	return set, nil
}
