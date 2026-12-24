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
	deleted := false
	for _, key := range keys {
		if key == "" {
			continue
		}
		gone, err := v.deleteSecrets(key)
		deleted = deleted || len(gone) > 0
		var told error // what went is gone, whatever failed after it
		for _, b := range gone {
			if secret, ok := bucketSecrets[b]; ok {
				v.tell(Account{Key: key}, secret, "", &told)
			}
		}
		if err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

// bucketSecrets are the secrets of secretBuckets Options.Changed names.
var bucketSecrets = map[string]string{
	store.BucketPasswords: SecretPassword, store.BucketTOTP: SecretTOTP,
	store.BucketConsolePasswords: SecretConsolePassword, store.BucketAppPasswords: SecretAppPassword,
}

// deleteSecrets is DeleteSecrets for one key; it lists the buckets that
// had one.
func (v *Vault) deleteSecrets(key string) (gone []string, err error) {
	// The order of the locks is that of every path (Vault).
	defer v.links.lock(key)()
	defer v.passwords.lock(key)()
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	for _, b := range secretBuckets {
		err := v.st.Delete(b, key)
		switch {
		case err == nil:
			gone = append(gone, b)
			v.written.Store(true)
		case errors.Is(err, store.ErrNotFound):
		default:
			return gone, fmt.Errorf("vault: delete secrets: %w", err)
		}
	}
	return gone, nil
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
