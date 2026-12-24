package vault

// This file: the move of the 2FA records written before one 2FA per
// account (SPEC §32.1). It is a remainder of a migration (CHANGELOG.md
// 0.39.0) and goes away in a separate change once the stores of the
// owner are updated.

import (
	"encoding/json"
	"fmt"
	"strings"

	"aldap/internal/events"
	"aldap/internal/store"
)

// legacyConsolePrefix is the key prefix the console 2FA and its links
// were kept under before one 2FA per account.
const legacyConsolePrefix = "admin:"

// legacyConsolePurpose is the purpose of the old links for connecting the
// 2FA of the console.
const legacyConsolePurpose = "admin_2fa"

// MergeReport counts what MergeTOTP changed.
type MergeReport struct {
	// Merged: accounts that had both secrets; the console secret stays.
	Merged int
	// Moved: accounts that had the console secret only.
	Moved int
	// Self: page secrets marked as connected by the person.
	Self int
	// Links: old links for connecting the console 2FA, revoked.
	Links int
}

// Changed reports whether the pass changed anything.
func (r MergeReport) Changed() bool { return r != MergeReport{} }

// MergeTOTP brings the 2FA records to one secret per account (SPEC
// §32.1): both secrets — the console one stays as OriginLink and the
// user page shows a notice; the console secret only — it becomes the one
// secret (OriginLink); the page secret only — it stays (OriginSelf). The
// old links for connecting the console 2FA are revoked: the console link
// sets the console password as well (SPEC §32.2). nameOf names an
// account by its key for the events; it may return "". A store already
// moved is left as it is, so the pass runs at every unlock.
func (v *Vault) MergeTOTP(nameOf func(key string) string) (MergeReport, error) {
	rep, err := v.mergeSecrets(nameOf)
	if err != nil {
		return rep, err
	}
	n, err := v.revokeLegacyLinks()
	rep.Links = n
	return rep, err
}

// mergeSecrets is the part of MergeTOTP for the 2FA records.
func (v *Vault) mergeSecrets(nameOf func(key string) string) (MergeReport, error) {
	v.totpMu.Lock()
	defer v.totpMu.Unlock()
	var rep MergeReport
	recs := map[string]*totpRecord{}
	err := v.st.ForEach(store.BucketTOTP, func(key string, raw []byte) error {
		var r totpRecord
		if err := json.Unmarshal(raw, &r); err != nil || len(r.Secret) == 0 {
			return fmt.Errorf("vault: 2FA record: %w", store.ErrCorrupted)
		}
		recs[key] = &r
		return nil
	})
	if err != nil {
		return rep, storeErr(err)
	}
	name := func(key string) string {
		if n := nameOf(key); n != "" {
			return n
		}
		return key
	}
	for key, r := range recs {
		acct, ok := strings.CutPrefix(key, legacyConsolePrefix)
		if !ok || acct == "" {
			continue
		}
		_, both := recs[acct]
		r.Origin = OriginLink
		r.Merged = both
		if err := v.putTOTP(acct, r); err != nil {
			return rep, err
		}
		if err := v.st.Delete(store.BucketTOTP, key); err != nil {
			return rep, storeErr(err)
		}
		delete(recs, acct)
		v.reuse.drop(acct)
		if both {
			rep.Merged++
		} else {
			rep.Moved++
		}
		v.ev.Emit(events.Event{Event: events.TOTPMerged, Level: events.LevelLow, Account: name(acct), Data: map[string]any{"kept": OriginLink, "both": both}})
	}
	for key, r := range recs {
		if strings.HasPrefix(key, legacyConsolePrefix) || r.Origin != "" {
			continue
		}
		r.Origin = OriginSelf
		if err := v.putTOTP(key, r); err != nil {
			return rep, err
		}
		rep.Self++
	}
	return rep, nil
}

// revokeLegacyLinks removes the links for connecting the console 2FA made
// before one 2FA per account.
func (v *Vault) revokeLegacyLinks() (int, error) {
	var old []string
	legacy := func(key string, r *linkRecord) bool {
		return r.Purpose == legacyConsolePurpose || strings.HasPrefix(key, legacyConsolePrefix)
	}
	err := v.st.ForEach(store.BucketLinks, func(key string, raw []byte) error {
		var r linkRecord
		if json.Unmarshal(raw, &r) == nil && legacy(key, &r) {
			old = append(old, key)
		}
		return nil
	})
	if err != nil {
		return 0, storeErr(err)
	}
	n := 0
	for _, key := range old {
		gone, err := v.revokeIf(store.BucketLinks, key, RevokedUpgrade, func(r *linkRecord) bool {
			was := legacy(key, r)
			// The event names the purpose the link would have now.
			r.Purpose = PurposeConsole
			return was
		})
		if err != nil {
			return 0, err
		}
		if gone {
			n++
		}
	}
	return n, nil
}
