package main

// This file: whose log of actions with personal data an action belongs to
// (SPEC §27.6) when no copy of the directory has the person any more: the
// record of lost access, the sign-ins themselves, or the name alone. The
// log never holds such a name: its key is made of a keyed hash.

import (
	"context"
	"errors"
	"slices"
	"strings"

	"aldap/internal/api"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/signin"
	"aldap/internal/store"
)

// macLabelLogName is the label of the hash of a name in the log.
const macLabelLogName = "privacy-log-name"

// logNameKey is the key of the log for a name, or its hash of
// events.hash_accounts, that denotes no account.
func (v *vaultState) logNameKey(name string) (string, error) {
	mac, err := v.st.MAC(macLabelLogName, []byte(strings.ToLower(strings.TrimSpace(name))))
	if err != nil {
		return "", err
	}
	return privacy.NameKey(mac), nil
}

// signinNameKey is logNameKey of a name as the events write it.
func (v *vaultState) signinNameKey(name string) (string, error) {
	if h, ok := v.accountHash(name); ok {
		name = h
	}
	return v.logNameKey(name)
}

// lostNamed finds the account that left the copies of the directory by any
// of its names; false when none or several have it.
func (v *vaultState) lostNamed(name string) (dirstate.Account, bool, error) {
	records, err := v.lostRecords()
	if err != nil {
		return dirstate.Account{}, false, err
	}
	var found []dirstate.Account
	for _, r := range records {
		if slices.ContainsFunc(signinNamesOf(&r.Account), func(n string) bool { return strings.EqualFold(n, strings.TrimSpace(name)) }) {
			found = append(found, r.Account)
		}
	}
	if len(found) != 1 {
		return dirstate.Account{}, false, nil
	}
	return found[0], true, nil
}

// signinOwners are the keys of the log for the sign-ins q selects by a
// name no copy and no record of lost access has: those of the accounts the
// sign-ins belong to and, for sign-ins without an account or without any,
// the one of the name.
func (d *daemon) signinOwners(v *vaultState, q *signin.Query) ([]string, error) {
	var keys []string
	unowned := false
	note := func(r *events.Record) bool {
		switch {
		case r.OfEmergency(): // no person
		case r.Key == "":
			unowned = true
		case !slices.Contains(keys, r.Key):
			keys = append(keys, r.Key)
		}
		return true
	}
	if v.history != nil && v.history.h.Kept() {
		if err := v.history.h.Each(*q, note); err != nil {
			return nil, err
		}
	} else {
		all := *q
		all.Limit = maxSigninOwners
		recs := signin.Recent(d.state.bus, &all)
		for i := range recs {
			note(&recs[i])
		}
	}
	if !unowned && len(keys) > 0 {
		return keys, nil
	}
	key, err := v.signinNameKey(q.Accounts[0])
	if err != nil {
		return nil, err
	}
	return append(keys, key), nil
}

// maxSigninOwners bounds the events read for signinOwners.
const maxSigninOwners = 100000

// signinKeys are the keys of the log for the sign-ins of recs: the
// account a record names, else the account its name or the hash of its name
// denotes now, else the key of that name.
func (d *daemon) signinKeys(v *vaultState, recs []events.Record) ([]string, error) {
	seen, done := map[string]bool{}, map[string]bool{}
	var hashes map[string]string
	for i := range recs {
		r := &recs[i]
		if r.OfEmergency() {
			continue // no person
		}
		if r.Key != "" {
			seen[r.Key] = true
			continue
		}
		name := strings.ToLower(r.Account)
		if name == "" {
			name = r.AccountHash
		}
		if name == "" || done[name] {
			continue
		}
		done[name] = true
		key := ""
		if r.Account == "" {
			if hashes == nil {
				var err error
				if hashes, err = d.hashedNames(v); err != nil {
					return nil, err
				}
			}
			key = hashes[r.AccountHash]
		} else if ca, err := d.findCopyAccount(r.Account); err == nil {
			key = ca.acct.Key()
		} else if a, ok, err := v.lostNamed(r.Account); err != nil {
			return nil, err
		} else if ok {
			key = a.Key()
		}
		if key == "" {
			var err error
			if key, err = v.logNameKey(name); err != nil {
				return nil, err
			}
		}
		seen[key] = true
	}
	return sortedKeys(seen), nil
}

// hashedNames maps the hashes of the names people sign in with
// (events.hash_accounts) to their accounts: those of the copies and those
// that left them. A name of several accounts is left out.
func (d *daemon) hashedNames(v *vaultState) (map[string]string, error) {
	out := map[string]string{}
	put := func(a *dirstate.Account) {
		key := a.Key()
		for _, h := range d.signinHashes(signinNamesOf(a)) {
			if have, ok := out[h]; ok && have != key {
				out[h] = ""
				continue
			}
			out[h] = key
		}
	}
	accts := d.copyAccounts()
	for i := range accts {
		put(&accts[i].acct)
	}
	records, err := v.lostRecords()
	if err != nil {
		return nil, err
	}
	for k, r := range records {
		if d.personOfKey(k).key == "" {
			put(&r.Account)
		}
	}
	return out, nil
}

// loggedPerson is the person whose log name asks for: one personOf finds,
// else an account that left the copies, else what the log has under the
// name itself.
func (d *daemon) loggedPerson(ctx context.Context, name string) (person, error) {
	p, err := d.personOf(ctx, name)
	if err == nil || !errors.Is(err, api.ErrNotFound) {
		return p, err
	}
	v := d.state.vault
	a, ok, lostErr := v.lostNamed(name)
	if lostErr != nil {
		return person{}, vaultAPIError(lostErr)
	}
	if ok {
		return person{key: a.Key(), account: a.Name()}, nil
	}
	for _, key := range []func(string) (string, error){v.signinNameKey, v.logNameKey} {
		k, keyErr := key(name)
		if keyErr != nil {
			return person{}, vaultAPIError(keyErr)
		}
		has, hasErr := v.st.HasPrefix(store.BucketPrivacyLog, k+"\x00")
		if hasErr != nil {
			return person{}, vaultAPIError(hasErr)
		}
		if has {
			return person{key: k, account: strings.TrimSpace(name)}, nil
		}
	}
	return person{}, err
}
