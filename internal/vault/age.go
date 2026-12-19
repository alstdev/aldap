package vault

// This file: the age of passwords (SPEC §31.9). A limit is a setting per
// kind of password: the own password, the password of the console and the
// password of each application. The store keeps, for each kind, the limit
// last seen and since when it is in force, so that a limit turned on or
// shortened ends no password earlier than the warning period after the
// change.

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"aldap/internal/store"
)

// Kinds of passwords with an age.
const (
	AgeMain      = "main"
	AgeConsole   = "console"
	ageAppPrefix = "app/"
)

// AgeApp is the kind of the password of the application of profile.
func AgeApp(profile string) string { return ageAppPrefix + profile }

// settingAgePrefix starts the keys of the records of the age.
const settingAgePrefix = "age/"

// ageRecord is the limit of a kind last seen (seconds, 0 = none) and the
// time it was turned on or last shortened.
type ageRecord struct {
	MaxS  int64     `json:"max_s"`
	Since time.Time `json:"since"`
}

// Age is a limit in force: Max (0 = none) and the warning period.
type Age struct {
	Max, Warning time.Duration
}

// States of the age of a password.
const (
	AgeOK       = "ok"
	AgeExpiring = "expiring"
	AgeExpired  = "expired"
)

// NoteAges records the limits in force, by kind (AgeMain, AgeConsole,
// AgeApp). A limit turned on or shortened is in force from now; a longer
// one keeps the time of the earlier change; a kind left out loses its
// record. Nothing is written when nothing changed. While the store is
// locked it fails: the core calls it again after the unlock.
func (v *Vault) NoteAges(limits map[string]time.Duration) error {
	s, err := v.loaded()
	if err != nil {
		return err
	}
	now := v.now().UTC()
	changed := false
	for kind, limit := range limits {
		if kind == "" || strings.ContainsRune(kind, 0) {
			return fmt.Errorf("vault: bad kind of password %q", kind)
		}
		rec, ok := s.age[kind]
		secs := int64(limit / time.Second)
		next := rec
		switch {
		case secs <= 0:
			next.MaxS = 0
		case !ok || rec.MaxS <= 0 || secs < rec.MaxS:
			next = ageRecord{MaxS: secs, Since: now}
		default:
			next.MaxS = secs
		}
		if (!ok && secs <= 0) || (ok && next.MaxS == rec.MaxS && next.Since.Equal(rec.Since)) {
			continue
		}
		raw, err := json.Marshal(next)
		if err != nil {
			return err
		}
		if err := v.st.Put(store.BucketSettings, settingAgePrefix+kind, raw); err != nil {
			return err
		}
		changed = true
	}
	for kind := range s.age {
		if _, ok := limits[kind]; ok {
			continue
		}
		if err := v.st.Delete(store.BucketSettings, settingAgePrefix+kind); err != nil {
			return err
		}
		changed = true
	}
	if changed {
		v.forget()
	}
	return nil
}

// Expires is the end of the age of a password of kind set at set; the
// zero time without a limit. A limit turned on or shortened ends no
// password earlier than the warning period after the change; before the
// change was recorded it counts from now.
func (v *Vault) Expires(kind string, set time.Time, a Age) time.Time {
	if a.Max <= 0 || set.IsZero() {
		return time.Time{}
	}
	end := set.Add(a.Max)
	since := v.now()
	if s, err := v.loaded(); err == nil {
		if rec, ok := s.age[kind]; ok && rec.MaxS > 0 {
			since = rec.Since
		}
	}
	if grace := since.Add(a.Warning); grace.After(end) {
		end = grace
	}
	return end.UTC()
}

// AgeStateOf is the state of a password whose age ends at expires (the
// zero time: no limit) at now: AgeOK, AgeExpiring within the warning
// period, AgeExpired after the end.
func AgeStateOf(expires, now time.Time, warning time.Duration) string {
	switch {
	case expires.IsZero():
		return AgeOK
	case !now.Before(expires):
		return AgeExpired
	case !now.Before(expires.Add(-warning)):
		return AgeExpiring
	}
	return AgeOK
}

// SetTime is when a password of an account was set; never its hash.
type SetTime struct {
	Key string
	// Kind is AgeMain, AgeConsole or AgeApp(profile).
	Kind string
	Set  time.Time
	// Flags are the marks of the password.
	Flags Flags
}

// SetTimes lists when every password of a kind in kinds was set, by
// account key; a record it cannot read is skipped (the check of that
// password reports it).
func (v *Vault) SetTimes(kinds map[string]bool) ([]SetTime, error) {
	var out []SetTime
	type setOnly struct {
		Set time.Time `json:"set"`
		passwordFlags
	}
	walk := func(bucket, kind string) error {
		if !kinds[kind] {
			return nil
		}
		return v.st.ForEach(bucket, func(key string, raw []byte) error {
			var r setOnly
			if json.Unmarshal(raw, &r) == nil && !r.Set.IsZero() {
				out = append(out, SetTime{Key: key, Kind: kind, Set: r.Set, Flags: r.public()})
			}
			return nil
		})
	}
	if err := walk(store.BucketPasswords, AgeMain); err != nil {
		return nil, storeErr(err)
	}
	if err := walk(store.BucketConsolePasswords, AgeConsole); err != nil {
		return nil, storeErr(err)
	}
	err := v.st.ForEach(store.BucketAppPasswords, func(key string, raw []byte) error {
		var r struct {
			Profiles map[string]setOnly `json:"profiles"`
		}
		if json.Unmarshal(raw, &r) == nil {
			for name, p := range r.Profiles {
				if kind := AgeApp(name); kinds[kind] && !p.Set.IsZero() {
					out = append(out, SetTime{Key: key, Kind: kind, Set: p.Set, Flags: p.public()})
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, storeErr(err)
	}
	return out, nil
}

// AgeProfile is the profile of a kind of AgeApp; false for another kind.
func AgeProfile(kind string) (string, bool) {
	return strings.CutPrefix(kind, ageAppPrefix)
}
