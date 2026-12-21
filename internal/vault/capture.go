package vault

// This file: a password kept at a sign-in (SPEC §26.3). Until the end of
// the capture period an account moved from another directory without an
// own password is checked by that directory; a password it accepts is
// kept here as an argon2id hash, and from then on only this one is
// checked. In server.mode = vault the directory password is never kept:
// nothing outside standalone calls this.

import (
	"context"
	"errors"
)

// ViaCapture marks a password kept at a sign-in the directory the account
// was moved from accepted.
const ViaCapture = "capture"

// CapturePassword keeps password, which the directory the account was
// moved from has just accepted, as the own password of the account. A
// password that breaks the policy or is breached is kept all the same and
// marked to be changed (SPEC §26.3); the result reports the mark. An
// account that got a password meanwhile, own or imported, keeps it:
// ErrHasPassword. The caller sends password_captured: it knows where the
// sign-in came from.
func (v *Vault) CapturePassword(ctx context.Context, a Account, password []byte) (bool, error) {
	if a.Key == "" {
		return false, errors.New("vault: account key is required")
	}
	if len(password) == 0 {
		return false, errors.New("vault: empty password")
	}
	if has, err := v.Has(a.Key); err != nil || has {
		if err == nil {
			err = ErrHasPassword
		}
		return false, err
	}
	hash, err := v.h.hash(ctx, password)
	if err != nil {
		return false, err
	}
	must := true
	if pol, err := v.Policy(); err == nil {
		must = len(pol.CheckOwn(password, append([]string{a.Name}, a.Names...))) > 0
	}
	if v.config().Breached.Contains(password) {
		must = true
	}
	v.pwMu.Lock()
	defer v.pwMu.Unlock()
	switch _, err := v.password(a.Key); {
	case err == nil:
		return false, ErrHasPassword
	case !errors.Is(err, ErrNotFound):
		return false, err
	}
	if err := v.putPassword(a.Key, &passwordRecord{Hash: hash, Set: v.now().UTC(), Via: ViaCapture, MustChange: must, NT: v.ntOf(a.Key, password)}); err != nil {
		return false, err
	}
	return must, nil
}
