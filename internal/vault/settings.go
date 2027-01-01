package vault

// This file: the settings kept in the store that override the
// configuration: the password policy (SPEC §18.4), the end of the
// transition period of a profile (SPEC §18.2), the end of keeping
// passwords at sign-in (SPEC §26.3), the lifetime of links and the
// settings of the user page (page.go).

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
	settingLink             = "link"
	settingPage             = "page"
	settingTransitionPrefix = "transition/"
	settingCapture          = "capture"
	// settingLinkCheck holds the record that a link refusal without a
	// link writes in place of the counted attempt; nothing reads it.
	settingLinkCheck = "link_check"
)

// settings is the cached content of the settings bucket.
type settings struct {
	policy     PolicyOverride
	link       linkSetting
	page       PageOverride
	transition map[string]transitionRecord
	// capture is the stored end of keeping passwords at sign-in; nil
	// without one.
	capture *transitionRecord
	// age holds the limits of the age last seen, by kind (age.go).
	age map[string]ageRecord
}

// linkSetting is the stored lifetime of new links, in seconds (0 = the
// value of the configuration).
type linkSetting struct {
	TTL int64 `json:"ttl_s,omitempty"`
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
	s := &settings{transition: map[string]transitionRecord{}, age: map[string]ageRecord{}}
	err := v.st.ForEach(store.BucketSettings, func(k string, raw []byte) error {
		switch {
		case k == settingPolicy:
			if err := json.Unmarshal(raw, &s.policy); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
		case k == settingLink:
			if err := json.Unmarshal(raw, &s.link); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
		case k == settingPage:
			if err := json.Unmarshal(raw, &s.page); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
			// A stored value outside the bounds is ignored, like a missing one.
			s.page = s.page.valid()
		case k == settingCapture:
			var t transitionRecord
			if err := json.Unmarshal(raw, &t); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
			s.capture = &t
		case strings.HasPrefix(k, settingAgePrefix):
			var a ageRecord
			if err := json.Unmarshal(raw, &a); err != nil {
				return fmt.Errorf("vault: setting %s: %w", k, store.ErrCorrupted)
			}
			s.age[strings.TrimPrefix(k, settingAgePrefix)] = a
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
// of the store that apply on top.
func (v *Vault) Policy() (Policy, error) {
	s, err := v.loaded()
	if err != nil {
		return Policy{}, err
	}
	c := v.config()
	return s.policy.Only(c.Applies).Apply(c.Policy), nil
}

// CheckConfig reports whether a reloaded configuration can be applied: c
// is valid, and the policy values kept in the store make a valid policy
// with it. A store that cannot be read now (locked) is not consulted.
func (v *Vault) CheckConfig(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if s, err := v.loaded(); err == nil {
		if err := s.policy.Only(c.Applies).Apply(c.Policy).Validate(); err != nil {
			return fmt.Errorf("policy together with the values kept in the store: %w", err)
		}
	}
	return nil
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
	c := v.config()
	if err := o.Only(c.Applies).Apply(c.Policy).Validate(); err != nil {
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
// value of the store when one is set and applies, else configured (the
// value of the configuration). A zero time means there is no transition
// period. While the settings cannot be read the answer is "none": the
// safe side, own passwords only.
func (v *Vault) Transition(profile string, configured time.Time) time.Time {
	s, err := v.loaded()
	if err != nil {
		return time.Time{}
	}
	if t, ok := s.transition[profile]; ok && v.config().Applies.has(TransitionKey(profile)) {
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

// TransitionOverrides returns the ends kept in the store, by profile.
func (v *Vault) TransitionOverrides() (map[string]time.Time, error) {
	s, err := v.loaded()
	if err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(s.transition))
	for name, t := range s.transition {
		out[name] = t.Until
	}
	return out, nil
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

// CaptureUntil returns the end of keeping passwords at sign-in (SPEC
// §26.3): the value of the store when one is set, else configured. A
// zero time means passwords are not kept. While the settings cannot be
// read the answer is "none": the safe side, own passwords only.
func (v *Vault) CaptureUntil(configured time.Time) time.Time {
	s, err := v.loaded()
	if err != nil {
		return time.Time{}
	}
	if s.capture != nil {
		return s.capture.Until
	}
	return configured
}

// CaptureOverride returns the end of keeping passwords at sign-in kept in
// the store.
func (v *Vault) CaptureOverride() (time.Time, bool, error) {
	s, err := v.loaded()
	if err != nil || s.capture == nil {
		return time.Time{}, false, err
	}
	return s.capture.Until, true, nil
}

// SetCaptureUntil keeps an end of keeping passwords at sign-in in the
// store; a zero time ends it now.
func (v *Vault) SetCaptureUntil(until time.Time) error {
	raw, err := json.Marshal(transitionRecord{Until: until.UTC()})
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketSettings, settingCapture, raw); err != nil {
		return err
	}
	v.forget()
	return nil
}

// ResetCaptureUntil removes the end kept in the store: the configuration
// applies again.
func (v *Vault) ResetCaptureUntil() error {
	return v.resetSetting(settingCapture)
}

// LinkTTL returns the lifetime of a new link: the value of the store when
// one is set and applies, else [vault.link] ttl. While the settings
// cannot be read the configuration applies.
func (v *Vault) LinkTTL() time.Duration {
	if d, ok, err := v.LinkTTLOverride(); err == nil && ok && v.config().Applies.has(KeyLinkTTL) {
		return d
	}
	return v.config().LinkTTL
}

// LinkTTLOverride returns the lifetime kept in the store.
func (v *Vault) LinkTTLOverride() (time.Duration, bool, error) {
	s, err := v.loaded()
	if err != nil {
		return 0, false, err
	}
	d := time.Duration(s.link.TTL) * time.Second
	// A stored value outside the bounds is ignored, like a missing one.
	if d < MinLinkTTL || d > MaxLinkTTL {
		return 0, false, nil
	}
	return d, true, nil
}

// SetLinkTTL keeps the lifetime of new links in the store (whole
// seconds, MinLinkTTL to MaxLinkTTL). Links that exist keep their time.
func (v *Vault) SetLinkTTL(d time.Duration) error {
	if d < MinLinkTTL || d > MaxLinkTTL || d%time.Second != 0 {
		return fmt.Errorf("link: ttl must be %s-%s in whole seconds", MinLinkTTL, MaxLinkTTL)
	}
	raw, err := json.Marshal(linkSetting{TTL: int64(d / time.Second)})
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketSettings, settingLink, raw); err != nil {
		return err
	}
	v.forget()
	return nil
}

// ResetLinkTTL removes the lifetime kept in the store: the configuration
// applies again.
func (v *Vault) ResetLinkTTL() error {
	return v.resetSetting(settingLink)
}
