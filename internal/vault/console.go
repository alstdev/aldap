package vault

// This file: the password of the admin console (SPEC §32.2), kept apart
// from the own password: the console accepts only it, and it opens
// nothing else.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// ConsoleMinLength is the least length of a console password, whatever
// [vault.policy] says (SPEC §32.2).
const ConsoleMinLength = 16

// RuleOtherPassword is the rule broken when the console password is the
// same as the own password of the account or that of an application.
const RuleOtherPassword Rule = "other_password"

// consoleRecord is the value of one account in the console_passwords
// bucket.
type consoleRecord struct {
	Hash string `json:"hash"`
	// History holds the hashes before it, newest first.
	History []string  `json:"history,omitempty"`
	Set     time.Time `json:"set"`
	By      string    `json:"by,omitempty"`
	passwordFlags
}

func (v *Vault) consolePassword(key string) (*consoleRecord, error) {
	raw, err := v.st.Get(store.BucketConsolePasswords, key)
	if err != nil {
		return nil, storeErr(err)
	}
	var r consoleRecord
	if err := json.Unmarshal(raw, &r); err != nil || r.Hash == "" {
		return nil, fmt.Errorf("vault: admin panel password record: %w", store.ErrCorrupted)
	}
	return &r, nil
}

func (v *Vault) putConsolePassword(key string, r *consoleRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketConsolePasswords, key, raw); err != nil {
		return err
	}
	v.written.Store(true)
	return nil
}

// ConsolePolicy is the policy of console passwords: [vault.policy] with a
// length of at least ConsoleMinLength.
func (v *Vault) ConsolePolicy() (Policy, error) {
	pol, err := v.Policy()
	if err != nil {
		return Policy{}, err
	}
	if pol.MinLength < ConsoleMinLength {
		pol.MinLength = ConsoleMinLength
	}
	if pol.MaxLength < pol.MinLength {
		pol.MaxLength = pol.MinLength
	}
	return pol, nil
}

// ConsolePasswordSetAt returns when the console password of the account
// was set; ok is false without one.
func (v *Vault) ConsolePasswordSetAt(key string) (time.Time, bool, error) {
	r, err := v.consolePassword(key)
	switch {
	case errors.Is(err, ErrNotFound):
		return time.Time{}, false, nil
	case err != nil:
		return time.Time{}, false, err
	}
	return r.Set, true, nil
}

// ConsolePasswords returns when the console password of every account
// that has one was set, by account key.
func (v *Vault) ConsolePasswords() (map[string]time.Time, error) {
	out := map[string]time.Time{}
	err := v.st.ForEach(store.BucketConsolePasswords, func(key string, raw []byte) error {
		var r consoleRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("vault: admin panel password record: %w", store.ErrCorrupted)
		}
		out[key] = r.Set
		return nil
	})
	return out, storeErr(err)
}

// CheckConsolePassword compares password with the console password of the
// account in constant time. Without a console password it computes
// nothing and returns NoPassword: the caller spends the same work with
// Dummy. A wrong password takes as long as the placeholder hash
// (equalize).
func (v *Vault) CheckConsolePassword(ctx context.Context, key string, password []byte) (Outcome, error) {
	start := time.Now()
	r, err := v.consolePassword(key)
	if errors.Is(err, ErrNotFound) {
		return NoPassword, nil
	}
	if err != nil {
		return Wrong, err
	}
	v.learnCosts()
	ok, _, err := v.h.verify(ctx, r.Hash, password)
	switch {
	case err != nil:
		return Wrong, err
	case !ok:
		v.equalize(ctx, r.Hash, start, len(password))
		return Wrong, nil
	}
	return OK, nil
}

// ConsoleHash checks a new console password of the account — the policy
// of console passwords, the breached list, its own history, and that it
// is neither the own password nor that of an application (PolicyError names
// the broken rules) — and returns its hash, for PutConsolePassword. Nothing
// is kept.
func (v *Vault) ConsoleHash(ctx context.Context, a Account, password []byte) (string, error) {
	if a.Key == "" {
		return "", errors.New("vault: account key is required")
	}
	pol, err := v.ConsolePolicy()
	if err != nil {
		return "", err
	}
	if err := v.checkNew(pol, pol.Check(password, append([]string{a.Name}, a.Names...)), a, password); err != nil {
		return "", err
	}
	cur, err := v.consolePassword(a.Key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return "", err
	}
	var past []string
	if cur != nil {
		past = append([]string{cur.Hash}, cur.History...)
	}
	if len(past) > pol.History {
		past = past[:pol.History]
	}
	for _, h := range past {
		same, err := v.sameAs(ctx, h, password)
		if err != nil {
			return "", err
		}
		if same {
			return "", &PolicyError{Rules: []Rule{RuleHistory}}
		}
	}
	if own, err := v.password(a.Key); err == nil {
		same, err := v.sameAs(ctx, own.Hash, password)
		if err != nil {
			return "", err
		}
		if same {
			return "", &PolicyError{Rules: []Rule{RuleOtherPassword}}
		}
	} else if !errors.Is(err, ErrNotFound) {
		return "", err
	}
	if err := v.notOfApp(ctx, a.Key, password); err != nil {
		return "", err
	}
	return v.h.hash(ctx, password)
}

// PutConsolePassword keeps hash, made by ConsoleHash, as the console
// password of the account; the one in force goes to the history. by names
// who did it: the account itself or the administrator of the link.
func (v *Vault) PutConsolePassword(a Account, hash, by string) (err error) {
	defer v.tell(a, SecretConsolePassword, by, &err)
	if a.Key == "" || hash == "" {
		return errors.New("vault: account key and hash are required")
	}
	pol, err := v.ConsolePolicy()
	if err != nil {
		return err
	}
	defer v.passwords.lock(a.Key)()
	cur, err := v.consolePassword(a.Key)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	var past []string
	if cur != nil {
		past = append([]string{cur.Hash}, cur.History...)
	}
	// The record keeps the hash in force and history-1 hashes before it.
	if n := pol.History - 1; n < 0 {
		past = nil
	} else if len(past) > n {
		past = past[:n]
	}
	if err := v.putConsolePassword(a.Key, &consoleRecord{Hash: hash, History: past, Set: v.now().UTC(), By: by}); err != nil {
		return err
	}
	v.ev.Emit(events.Event{Event: events.ConsolePasswordSet, Level: events.LevelMedium, Account: a.Name, Data: map[string]any{"by": by}})
	return nil
}

// DeleteConsolePassword removes the console password of the account and
// its history; ErrNotFound when it has none.
func (v *Vault) DeleteConsolePassword(key string) (err error) {
	defer v.tell(Account{Key: key}, SecretConsolePassword, "", &err)
	defer v.passwords.lock(key)()
	if err := v.st.Delete(store.BucketConsolePasswords, key); err != nil {
		return storeErr(err)
	}
	v.written.Store(true)
	return nil
}

// ConsoleRemovedRole is the reason of console_password_removed for an
// account that lost its role in the console (SPEC §32.2).
const ConsoleRemovedRole = "role"

// DropConsole removes the console password and the console link of every
// account whose key keep refuses: the accounts that lost their role in
// the console (SPEC §32.2). name gives the account name of a key for the
// events. It returns the number of console passwords removed.
func (v *Vault) DropConsole(keep func(key string) bool, name func(key string) string) (int, error) {
	var links []string
	err := v.st.ForEach(store.BucketConsoleLinks, func(k string, raw []byte) error {
		var r linkRecord
		if !keep(k) && json.Unmarshal(raw, &r) == nil {
			links = append(links, k)
		}
		return nil
	})
	if err != nil {
		return 0, storeErr(err)
	}
	for _, k := range links {
		if _, err := v.revokeIf(store.BucketConsoleLinks, k, RevokedRole, nil); err != nil {
			return 0, storeErr(err)
		}
	}
	keys, err := v.st.Keys(store.BucketConsolePasswords)
	if err != nil {
		return 0, storeErr(err)
	}
	n := 0
	for _, k := range keys {
		if keep(k) {
			continue
		}
		err := v.DeleteConsolePassword(k)
		switch {
		case errors.Is(err, ErrNotFound):
			continue // removed meanwhile
		case err != nil:
			return n, err
		}
		n++
		v.ev.Emit(events.Event{Event: events.ConsolePasswordRemoved, Level: events.LevelMedium, Account: name(k),
			Data: map[string]any{"reason": ConsoleRemovedRole}})
	}
	return n, nil
}

// sameAsConsole reports whether password is the console password of the
// account in force. The lock of the account need not be held.
func (v *Vault) sameAsConsole(ctx context.Context, key string, password []byte) (bool, error) {
	r, err := v.consolePassword(key)
	switch {
	case errors.Is(err, ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	return v.sameAs(ctx, r.Hash, password)
}
