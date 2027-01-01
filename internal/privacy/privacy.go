// Package privacy keeps the records of the personal data section
// (SPEC §27): the settings of the section that override [privacy] of the
// configuration, the data processing notice with its versions and the
// records of acknowledgement. Every record lives in vault.db;
// the core decides where the section works.
package privacy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/store"
)

// Store is what the package needs from internal/store.
type Store interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Modes the section works in. In ModeProxy the core keeps the 2FA of
// people and no password of theirs (SPEC §35.5).
const (
	ModeProxy      = "proxy"
	ModeVault      = "vault"
	ModeStandalone = "standalone"
)

// Config holds what the service takes from the configuration.
type Config struct {
	// Mode is server.mode.
	Mode string
	// Terms is [privacy] of the configuration.
	Terms config.Privacy
	// Fixed: the console changes nothing ([web.admin] console_read_only,
	// SPEC §32.11). The values and the texts kept in the store then do not
	// apply: the terms come from the configuration and a notice is
	// published with the default texts.
	Fixed bool
	// Applies reports whether the value the store keeps for a key of
	// [privacy] applies (config.ConsoleDecides); nil: every value does.
	Applies func(key string) bool
}

// Validate checks the configuration of the service.
func (c Config) Validate() error {
	if c.Mode != ModeProxy && c.Mode != ModeVault && c.Mode != ModeStandalone {
		return fmt.Errorf("privacy: unknown mode %q", c.Mode)
	}
	return c.Terms.Validate()
}

// Basis is what the automatic sections of the notice are built from
// besides the settings of the section. The caller reads it from the
// configuration, the copies of the directory or the own directory.
type Basis struct {
	// OrgName is the name of the organization on the user page: the
	// controller while none is set.
	OrgName string
	// Fields are the fields of people the service keeps.
	Fields []Field
	// Recipients are the applications and the fields each receives.
	Recipients []Recipient
	// Linux tells that the own directory keeps the data of sign-in to
	// Linux servers (standalone with [directory.posix]).
	Linux bool
	// AppPasswords tells that a profile takes passwords of applications
	// (profile password other than "main", SPEC §31.7).
	AppPasswords bool
	// Notifiers are the names of the API tokens of an external
	// notification system (scope passwords:read, SPEC §31.9): each
	// receives the login name, the identifier of the account and the age
	// of its passwords.
	Notifiers []string
	// InactivityNotifiers are the names of the API tokens of an external
	// notification system of the lock for inactivity (scope
	// inactivity:read, SPEC §34.3): each receives the login name, the
	// identifier of the account and when its access ends or ended.
	InactivityNotifiers []string
	// InactivityLock tells that a rule of the lock for inactivity is in
	// force (SPEC §34.5): the last action of a person also serves it.
	InactivityLock bool
	// FailureLocks tells that wrong passwords and codes close the sign-in
	// for a time ([ratelimit] enabled).
	FailureLocks bool
	// Lockdown tells that an attack closes the sign-in to the applications
	// by itself ([ratelimit.lockdown] auto).
	Lockdown bool
	// People counts the people who can read the notice; -1 = unknown.
	People int
	// BackupDays is how long the data of a deleted person stays in the
	// scheduled copies of the store (keep × every, SPEC §16.1); 0 when
	// they are off.
	BackupDays int
	// BrowserDays is how long a trusted browser without sign-ins is kept
	// ([trusted_browsers] idle, SPEC §39.10).
	BrowserDays int
	// Approvals: an application asks people to confirm their sign-ins on
	// the user page (SPEC §36.4).
	Approvals bool
	// Systems are the trusted systems that get the requests to confirm a
	// sign-in (SPEC §36.7), by name.
	Systems []System
	// Receivers are the receivers of events and the tokens that read data
	// of people besides Notifiers, InactivityNotifiers and Systems.
	Receivers []Receiver
	// Places are the recipients outside the servers of the organization.
	// Neither they nor the lists above name a recipient that gets nothing
	// (SPEC §47.5).
	Places []Place
}

// Options are the dependencies of the service.
type Options struct {
	Store  Store
	Events events.Sink
	Logger *slog.Logger
	// Now returns the current time (time.Now when nil).
	Now func() time.Time
	// Basis returns the basis of the notice.
	Basis func(ctx context.Context) (Basis, error)
	// Log is the log of actions with personal data; an export of the
	// records of acknowledgement is written to it.
	Log *Log
}

// Sentinel errors, matched with errors.Is.
var (
	// ErrNoNotice: no version of the notice is published yet.
	ErrNoNotice = errors.New("privacy: no version of the notice is published")
	// ErrNotFound: no such version or record.
	ErrNotFound = errors.New("privacy: not found")
	// ErrInvalid: a value is outside its bounds; the message says which.
	ErrInvalid = errors.New("privacy: invalid value")
	// ErrOldVersion: the version read is no longer the current one.
	ErrOldVersion = errors.New("privacy: a newer version of the notice is published")
	// ErrUnchanged: publishing would repeat the version in force.
	ErrUnchanged = errors.New("privacy: the notice did not change since the version in force")
	// ErrIncomplete: the name of the controller, its legal address or the
	// contact for questions about the data is not set, and a notice says all
	// three (SPEC §47.4); IncompleteError names what is missing.
	ErrIncomplete = errors.New("privacy: the notice does not say who processes the data")
)

// Record keys of the bucket privacy.
const (
	keySettings      = "settings"
	keyDraft         = "notice/draft"
	keyVersionPrefix = "notice/v/"
)

// Service keeps the records of the section. It is safe for concurrent use.
type Service struct {
	st    Store
	ev    events.Sink
	log   *slog.Logger
	now   func() time.Time
	basis func(ctx context.Context) (Basis, error)
	plog  *Log
	cfg   atomic.Pointer[Config]
	// cur keeps the version in force once read; Publish replaces it.
	cur atomic.Pointer[Version]
	// mu serializes the changes: the settings, the draft, publishing and
	// the records of acknowledgement.
	mu sync.Mutex
	// open keeps the terms Near read; changes counts the changes of
	// requests and breaches since the start.
	open    atomic.Pointer[openTerms]
	changes atomic.Uint64
}

// New returns the service of the section.
func New(o Options, c Config) (*Service, error) {
	if o.Store == nil || o.Basis == nil {
		return nil, errors.New("privacy: a store and a basis are required")
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	s := &Service{st: o.Store, ev: o.Events, log: o.Logger, now: o.Now, basis: o.Basis, plog: o.Log}
	if s.ev == nil {
		s.ev = events.SinkFunc(func(events.Event) {})
	}
	if s.log == nil {
		s.log = slog.New(slog.DiscardHandler)
	}
	if s.now == nil {
		s.now = time.Now
	}
	s.cfg.Store(&c)
	return s, nil
}

// Reload replaces the configuration.
func (s *Service) Reload(c Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	s.cfg.Store(&c)
	return nil
}

func (s *Service) config() *Config { return s.cfg.Load() }

// Mode is the mode the service works in.
func (s *Service) Mode() string { return s.config().Mode }

// TermsOverride holds the values of [privacy] kept in the store; a nil
// text or a missing number leaves the value of the configuration.
type TermsOverride struct {
	ControllerName    *string `json:"controller_name,omitempty"`
	ControllerAddress *string `json:"controller_address,omitempty"`
	Contact           *string `json:"contact,omitempty"`
	// Days holds the numbers keyed as config.PrivacyRanges.
	Days map[string]int `json:"days,omitempty"`
}

// Empty reports an override that changes nothing.
func (o TermsOverride) Empty() bool {
	return o.ControllerName == nil && o.ControllerAddress == nil && o.Contact == nil && len(o.Days) == 0
}

// check returns the errors of the set values, one per key.
func (o TermsOverride) check() map[string]error {
	out := map[string]error{}
	if v := o.ControllerName; v != nil {
		if err := config.CheckPrivacyText(*v, config.MaxControllerName); err != nil {
			out["controller_name"] = fmt.Errorf("controller_name %w", err)
		}
	}
	if v := o.ControllerAddress; v != nil {
		if err := config.CheckPrivacyText(*v, config.MaxControllerAddress); err != nil {
			out["controller_address"] = fmt.Errorf("controller_address %w", err)
		}
	}
	if v := o.Contact; v != nil {
		if err := config.CheckPrivacyText(*v, config.MaxPrivacyContact); err != nil {
			out["contact"] = fmt.Errorf("contact %w", err)
		}
	}
	known := map[string]config.PrivacyRange{}
	for _, r := range config.PrivacyRanges {
		known[r.Key] = r
	}
	for k, v := range o.Days {
		r, ok := known[k]
		switch {
		case !ok:
			out[k] = fmt.Errorf("%s is not a term of [privacy]", k)
		case v < r.Min || v > r.Max:
			out[k] = fmt.Errorf("%s must be %d-%d", k, r.Min, r.Max)
		}
	}
	return out
}

// Validate checks the set values against their bounds.
func (o TermsOverride) Validate() error {
	bad := o.check()
	keys := make([]string, 0, len(bad))
	for k := range bad {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > 0 {
		return fmt.Errorf("%w: %w", ErrInvalid, bad[keys[0]])
	}
	return nil
}

// valid returns o without the values outside their bounds: a stored value
// the bounds of a newer release refuse is ignored, like a missing one.
func (o TermsOverride) valid() TermsOverride {
	bad := o.check()
	if bad["controller_name"] != nil {
		o.ControllerName = nil
	}
	if bad["controller_address"] != nil {
		o.ControllerAddress = nil
	}
	if bad["contact"] != nil {
		o.Contact = nil
	}
	if len(o.Days) > 0 {
		days := map[string]int{}
		for k, v := range o.Days {
			if bad[k] == nil {
				days[k] = v
			}
		}
		o.Days = days
	}
	return o
}

// Only returns o with the values that apply (SPEC §32.11); without applies
// every value does.
func (o TermsOverride) Only(applies func(key string) bool) TermsOverride {
	if applies == nil {
		return o
	}
	for _, f := range []struct {
		key string
		v   **string
	}{{"controller_name", &o.ControllerName}, {"controller_address", &o.ControllerAddress}, {"contact", &o.Contact}} {
		if !applies(keyPrefix + f.key) {
			*f.v = nil
		}
	}
	days := make(map[string]int, len(o.Days))
	for k, n := range o.Days {
		if applies(keyPrefix + k) {
			days[k] = n
		}
	}
	o.Days = days
	return o
}

// keyPrefix starts every key of [privacy].
const keyPrefix = "privacy."

// Apply returns base with the set values of o.
func (o TermsOverride) Apply(base config.Privacy) config.Privacy {
	if v := o.ControllerName; v != nil {
		base.ControllerName = *v
	}
	if v := o.ControllerAddress; v != nil {
		base.ControllerAddress = *v
	}
	if v := o.Contact; v != nil {
		base.Contact = *v
	}
	for k, v := range o.Days {
		switch k {
		case "grace_days":
			base.GraceDays = v
		case "anonymise_after_days":
			base.AnonymiseAfterDays = v
		case "copy_available_days":
			base.CopyAvailableDays = v
		case "breach_log_days":
			base.BreachLogDays = v
		case "postpone_max_days":
			base.PostponeMaxDays = v
		case "mass_guard":
			base.MassGuard = v
		case "change_notice_days":
			base.ChangeNoticeDays = v
		case "signin_history_days":
			base.SigninHistoryDays = v
		case "change_values_days":
			base.ChangeValuesDays = v
		}
	}
	return base
}

// TermsOverride returns the values kept in the store.
func (s *Service) TermsOverride() (TermsOverride, error) {
	raw, err := s.st.Get(store.BucketPrivacy, keySettings)
	if errors.Is(err, store.ErrNotFound) {
		return TermsOverride{}, nil
	}
	if err != nil {
		return TermsOverride{}, err
	}
	var o TermsOverride
	if err := json.Unmarshal(raw, &o); err != nil {
		return TermsOverride{}, fmt.Errorf("privacy: settings: %w", store.ErrCorrupted)
	}
	return o.valid(), nil
}

// Terms returns the values in force: the configuration with the values of
// the store that apply on top.
func (s *Service) Terms() (config.Privacy, error) {
	c := s.config()
	if c.Fixed {
		return c.Terms, nil
	}
	o, err := s.TermsOverride()
	if err != nil {
		return config.Privacy{}, err
	}
	return o.Only(c.Applies).Apply(c.Terms), nil
}

// SetTermsOverride replaces the values kept in the store. An empty
// override is a reset to the configuration.
func (s *Service) SetTermsOverride(o TermsOverride) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if o.Empty() {
		err := s.st.Delete(store.BucketPrivacy, keySettings)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	if err := o.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return s.st.Put(store.BucketPrivacy, keySettings, raw)
}
