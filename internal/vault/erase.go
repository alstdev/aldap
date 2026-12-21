package vault

import (
	"errors"
	"fmt"

	"aldap/internal/store"
)

// This file: the deletion of the secrets of an account that lost its
// access, after privacy.grace_days (SPEC §27.5).

// secretBuckets hold the secrets of an account by account key: the own
// password with its history and NT hash, the 2FA secret, the console
// password with its history, the links and the passwords of applications
// (SPEC §31.7).
var secretBuckets = []string{store.BucketPasswords, store.BucketTOTP, store.BucketLinks, store.BucketConsolePasswords, store.BucketConsoleLinks, store.BucketAppPasswords, store.BucketTOTPLinks}

// DeleteSecrets deletes the own password with its history and NT hash,
// the 2FA secret, the console password, the links and the passwords of
// applications of every key given.
// It sends no event: the planned deletion reports the count
// (data_deleted). It reports whether anything was deleted.
func (v *Vault) DeleteSecrets(keys ...string) (bool, error) {
	// The order of the locks is that of every path: links, passwords,
	// 2FA (Vault).
	v.linkMu.Lock()
	defer v.linkMu.Unlock()
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	deleted := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		for _, b := range secretBuckets {
			err := v.st.Delete(b, key)
			switch {
			case err == nil:
				deleted = true
				v.written.Store(true)
			case errors.Is(err, store.ErrNotFound):
			default:
				return deleted, fmt.Errorf("vault: delete secrets: %w", err)
			}
		}
	}
	return deleted, nil
}

// HasSecrets reports whether the key has any of the secrets DeleteSecrets
// deletes.
func (v *Vault) HasSecrets(key string) (bool, error) {
	for _, b := range secretBuckets {
		_, err := v.st.Get(b, key)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, store.ErrNotFound):
		default:
			return false, err
		}
	}
	return false, nil
}

// SecretKeys returns the keys that have any secret DeleteSecrets deletes.
func (v *Vault) SecretKeys() (map[string]bool, error) {
	out := map[string]bool{}
	for _, b := range secretBuckets {
		keys, err := v.keySet(b)
		if err != nil {
			return nil, err
		}
		for k := range keys {
			out[k] = true
		}
	}
	return out, nil
}
