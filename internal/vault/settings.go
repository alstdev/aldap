package vault

// This file: the settings kept in the store that override the
// configuration: the password policy (SPEC §18.4) and the end of the
// transition period of a profile (SPEC §18.2).

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"aldap/internal/store"
)

// Keys of the settings bucket.
const (
	settingPolicy           = "policy"
	settingTransitionPrefix = "transition/"
)

// settings is the cached content of the settings bucket.
type settings struct {
	policy     PolicyOverride
	transition map[string]transitionRecord
}

// transitionRecord is the stored end of the transition period of a
// profile; a zero Until means "no transition period".
type transitionRecord struct {
	Until time.Time `json:"until"`
}

// loaded returns the cached settings, reading them on first use. While
// the store is locked it fails and nothing is cached.
func (v *Vault) loaded() (*settings, error) {
	v.setMu.Lock()
	defer v.setMu.Unlock()
	if v.settings != nil {
		return v.settings, nil
	}
	s := &settings{transition: map[string]transitionRecord{}}
	err := v.st.ForEach(store.BucketSettings, func(k string, raw []byte) error {
		switch {
		case k == settingPolicy:
			if err := json.Unmarshal(raw, &s.policy); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
		case strings.HasPrefix(k, settingTransitionPrefix):
			var t transitionRecord
			if err := json.Unmarshal(raw, &t); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
			s.transition[strings.TrimPrefix(k, settingTransitionPrefix)] = t
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	v.settings = s
	return s, nil
}

// forget drops the cache after a change.
func (v *Vault) forget() {
	v.setMu.Lock()
	v.settings = nil
	v.setMu.Unlock()
}

// Policy returns the policy in force: the configuration with the values
// of the store on top.
func (v *Vault) Policy() (Policy, error) {
	s, err := v.loaded()
	if err != nil {
		return Policy{}, err
	}
	return s.policy.Apply(v.config().Policy), nil
}

// PolicyOverride returns the values kept in the store.
func (v *Vault) PolicyOverride() (PolicyOverride, error) {
	s, err := v.loaded()
	if err != nil {
		return PolicyOverride{}, err
	}
	return s.policy, nil
}

// SetPolicyOverride replaces the values kept in the store; the resulting
// policy must be valid. An empty override is a reset.
func (v *Vault) SetPolicyOverride(o PolicyOverride) error {
	if o.Empty() {
		return v.ResetPolicy()
	}
	if err := o.Apply(v.config().Policy).Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketSettings, settingPolicy, raw); err != nil {
		return err
	}
	v.forget()
	return nil
}

// ResetPolicy removes the values kept in the store: the configuration
// applies again.
func (v *Vault) ResetPolicy() error {
	return v.resetSetting(settingPolicy)
}

func (v *Vault) resetSetting(key string) error {
	if err := v.st.Delete(store.BucketSettings, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	v.forget()
	return nil
}

// Transition returns the end of the transition period of a profile: the
// value of the store when one is set, else configured (the value of the
// configuration). A zero time means there is no transition period. While
// the settings cannot be read the answer is "none": the safe side, own
// passwords only.
func (v *Vault) Transition(profile string, configured time.Time) time.Time {
	s, err := v.loaded()
	if err != nil {
		return time.Time{}
	}
	if t, ok := s.transition[profile]; ok {
		return t.Until
	}
	return configured
}

// TransitionOverride returns the end kept in the store for a profile.
func (v *Vault) TransitionOverride(profile string) (time.Time, bool, error) {
	s, err := v.loaded()
	if err != nil {
		return time.Time{}, false, err
	}
	t, ok := s.transition[profile]
	return t.Until, ok, nil
}

// SetTransition keeps an end of the transition period of a profile in
// the store; a zero time ends the period now.
func (v *Vault) SetTransition(profile string, until time.Time) error {
	if profile == "" || strings.ContainsAny(profile, "/\x00") {
		return errors.New("vault: bad profile name")
	}
	raw, err := json.Marshal(transitionRecord{Until: until.UTC()})
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketSettings, settingTransitionPrefix+profile, raw); err != nil {
		return err
	}
	v.forget()
	return nil
}

// ResetTransition removes the end kept in the store: the configuration
// applies again.
func (v *Vault) ResetTransition(profile string) error {
	return v.resetSetting(settingTransitionPrefix + profile)
}
