package main

// The lock for inactivity (SPEC §34): the core records the limits in
// force, refuses the binds of the accounts it locked (internal/vdir), and
// a pass over the accounts of the copies locks those inactive for longer
// than a limit. Nothing is written to the directory.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/events"
	"aldap/internal/inactivity"
	"aldap/internal/store"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// inactiveSweepInterval is how often the accounts are looked at: the
// limits are days long.
const inactiveSweepInterval = 15 * time.Minute

// inactiveLimits are the rules of cfg: the account ([vault.policy]
// inactive_lock_after) and each application with mode = proxy whose
// limit in force is on. Outside vault and standalone there are none.
func inactiveLimits(cfg *config.Config) inactivity.Limits {
	l := inactivity.Limits{Apps: map[string]inactivity.Rule{}}
	if cfg.Server.Mode != "vault" && cfg.Server.Mode != "standalone" {
		return l
	}
	p := &cfg.Vault.Policy
	if after := p.InactiveLockAfter.D(); after > 0 {
		l.Account = inactivity.Rule{After: after, Warning: p.InactiveWarningOf()}
	}
	for name, prof := range cfg.Profiles {
		if prof.Mode != "proxy" {
			continue
		}
		if after, warning := prof.AppInactive(p); after > 0 {
			l.Apps[name] = inactivity.Rule{After: after, Warning: warning}
		}
	}
	return l
}

// inactiveConfig is cfg with the values the console keeps for the lock
// for inactivity; false while they cannot be read (the store is locked).
func (v *vaultState) inactiveConfig(cfg *config.Config) (*config.Config, bool) {
	if v.pw == nil || !cfg.ConsoleMayEditGroup(config.GroupPolicy) {
		return cfg, true
	}
	o, err := v.pw.PolicyOverride()
	if err != nil {
		return cfg, false
	}
	return withInactiveOverride(cfg, o), true
}

// withInactiveOverride returns cfg with the stored values of the lock for
// inactivity on top of [vault.policy] (SPEC §34.5), as a copy: cfg does
// not change. The caller checks that the console may change the group
// policy.
func withInactiveOverride(cfg *config.Config, o vault.PolicyOverride) *config.Config {
	if o.InactiveLockAfter == nil && o.AppInactiveAfter == nil && o.InactiveWarning == nil {
		return cfg
	}
	c := *cfg
	p := &c.Vault.Policy
	if s := o.InactiveLockAfter; s != nil {
		p.InactiveLockAfter = config.Duration(time.Duration(*s) * time.Second)
	}
	if s := o.AppInactiveAfter; s != nil {
		p.AppInactiveAfter = config.Duration(time.Duration(*s) * time.Second)
	}
	if s := o.InactiveWarning; s != nil {
		p.InactiveWarning = config.InactiveWarningText(*s)
	}
	return &c
}

// inactivityView is the lock for inactivity in the settings: the stored
// values are in force while the console may change the group policy.
func inactivityView(cfg *config.Config, stored vault.PolicyOverride) api.InactivitySettings {
	eff := cfg
	if cfg.ConsoleMayEditGroup(config.GroupPolicy) {
		eff = withInactiveOverride(cfg, stored)
	}
	warning := func(c *config.Config) int64 { return seconds(c.Vault.Policy.InactiveWarningOf()) }
	return api.InactivitySettings{
		ConfiguredAccountS: seconds(cfg.Vault.Policy.InactiveLockAfter.D()), ConfiguredAppS: seconds(cfg.Vault.Policy.AppInactiveAfter.D()),
		ConfiguredWarningS: warning(cfg),
		AccountS:           seconds(eff.Vault.Policy.InactiveLockAfter.D()), AppS: seconds(eff.Vault.Policy.AppInactiveAfter.D()), WarningS: warning(eff),
		MinS: seconds(config.InactiveMin), MaxS: seconds(config.InactiveMax),
		MinWarningS: seconds(config.InactiveWarningMin), MaxWarningS: seconds(config.InactiveWarningMax),
	}
}

// checkInactivitySettings checks the stored lock for inactivity as aldap
// check does (in seconds, so that no value overflows a time.Duration):
// the bounds, a warning shorter than each limit in force, and the copy
// each application under a rule needs.
func checkInactivitySettings(cfg *config.Config, o vault.PolicyOverride) error {
	limit := func(key string, s *int64, lo, hi time.Duration) error {
		if s == nil || *s == 0 || (*s >= seconds(lo) && *s <= seconds(hi)) {
			return nil
		}
		return fmt.Errorf("%w: vault.policy.%s: must be 0 (off) or between %d and %d seconds", api.ErrBadRequest, key, seconds(lo), seconds(hi))
	}
	for _, k := range []struct {
		key    string
		s      *int64
		lo, hi time.Duration
	}{
		{"inactive_lock_after", o.InactiveLockAfter, config.InactiveMin, config.InactiveMax},
		{"app_inactive_after", o.AppInactiveAfter, config.InactiveMin, config.InactiveMax},
		{"inactive_warning", o.InactiveWarning, config.InactiveWarningMin, config.InactiveWarningMax},
	} {
		if err := limit(k.key, k.s, k.lo, k.hi); err != nil {
			return err
		}
	}
	if err := withInactiveOverride(cfg, o).CheckInactive(); err != nil {
		return fmt.Errorf("%w: %v", api.ErrBadRequest, err) //nolint:errorlint // one sentinel, the cause as text
	}
	return nil
}

// newInactive returns the lock for inactivity of vault and standalone
// mode (nil otherwise) and the channel that asks for a pass.
func newInactive(cfg *config.Config, st *store.Store) (*inactivity.Tracker, chan struct{}) {
	if cfg.Server.Mode != "vault" && cfg.Server.Mode != "standalone" {
		return nil, nil
	}
	return inactivity.New(st, vaultClock), make(chan struct{}, 1)
}

// configureInactive follows cfg: the limits in force are recorded.
func (v *vaultState) configureInactive(cfg *config.Config) {
	if v.inactive == nil {
		return
	}
	v.inactiveCfg.Store(cfg)
	v.noteInactive()
}

// noteInactive records the limits in force: after the start, an unlock,
// a reload and a change in the console. While the store is locked the
// limits seen last stay.
func (v *vaultState) noteInactive() {
	cfg := v.inactiveCfg.Load()
	if v.inactive == nil || cfg == nil {
		return
	}
	cfg, ok := v.inactiveConfig(cfg)
	if !ok {
		return
	}
	if err := v.inactive.Note(inactiveLimits(cfg)); err != nil && !errors.Is(err, store.ErrLocked) {
		v.logger().Error("limits of the lock for inactivity not recorded: a limit counts from the next record", "err", err)
	}
	v.kickInactive()
}

// loadInactive reads the locks for inactivity: with the store locked the
// keys alone still lock.
func (v *vaultState) loadInactive() {
	if v.inactive == nil {
		return
	}
	if err := v.inactive.Load(); err != nil {
		v.logger().Error("locks for inactivity unreadable: their accounts stay locked", "err", err)
	}
}

// kickInactive asks for a pass over the accounts now.
func (v *vaultState) kickInactive() {
	select {
	case v.inactiveKick <- struct{}{}:
	default:
	}
}

// inactiveOptions gives a profile the lock for inactivity: vault and
// standalone, mode = proxy.
func (v *vaultState) inactiveOptions(p *config.Profile, o *vdir.Options) {
	if v.inactive != nil && p.Mode == "proxy" {
		o.Inactive = v.inactive
	}
}

// inactiveLoop looks at the accounts every inactiveSweepInterval and when
// kicked.
func (d *daemon) inactiveLoop(ctx context.Context) {
	v := d.state.vault
	for {
		v.sweepInactive()
		t := time.NewTimer(inactiveSweepInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-v.inactiveKick:
			t.Stop()
		}
	}
}

// inactiveAccounts lists the accounts of every copy with their profiles,
// their last action and whether they are exempt; only, when set, keeps
// that account alone. false while a copy is missing (nobody's activity is
// known then).
func (v *vaultState) inactiveAccounts(only string) ([]inactivity.Account, bool) {
	var copies map[string]seenAccount
	var ok bool
	if v.own != nil {
		copies, ok = v.own.copiesNow()
	} else {
		copies, ok = v.copiesNow()
	}
	if !ok {
		return nil, false
	}
	marks, err := v.activity.Keys()
	if err != nil {
		return nil, false
	}
	service := v.serviceAccounts()
	out := make([]inactivity.Account, 0, len(copies))
	for key, s := range copies {
		if only != "" && key != only || s.acct.Shared {
			continue // nobody signs in with a shared key: no activity to tell
		}
		a := inactivity.Account{Key: key, Name: accountName(s), Profiles: s.profiles}
		if dn := service[s.upstream]; dn != "" && canonDN(s.acct.DN) == dn {
			a.Exempt = true
		}
		if marks[key] {
			m, ok, err := v.activity.Get(key)
			if err != nil {
				return nil, false
			}
			if ok {
				a.Last = m.Last
			}
		}
		out = append(out, a)
	}
	return out, true
}

// accountName is the name an event gives an account.
func accountName(s seenAccount) string {
	for _, n := range []string{s.acct.SAM, s.acct.UPN, s.acct.DN} {
		if n = strings.TrimSpace(n); n != "" {
			return n
		}
	}
	return ""
}

// serviceAccounts are the service accounts of the upstreams by upstream name,
// as canonical DNs: never counted or locked (SPEC §34.2).
func (v *vaultState) serviceAccounts() map[string]string {
	cfg := v.inactiveCfg.Load()
	out := map[string]string{}
	if cfg == nil {
		return out
	}
	for name, u := range cfg.Upstreams {
		if u != nil && strings.TrimSpace(u.BindDN) != "" {
			out[name] = canonDN(u.BindDN)
		}
	}
	return out
}

// sweepInactive is one pass: the accounts inactive for longer than a
// limit are locked, each with its event.
func (v *vaultState) sweepInactive() {
	if v.inactive == nil || v.st.Locked() {
		return
	}
	accounts, ok := v.inactiveAccounts("")
	if !ok {
		return
	}
	locked, err := v.inactive.Sweep(accounts)
	if err != nil {
		if !errors.Is(err, store.ErrLocked) {
			v.logger().Error("accounts not checked for inactivity", "err", err)
		}
		return
	}
	for _, l := range locked {
		ev := events.Event{Event: events.AccountInactiveLocked, Level: events.LevelMedium, Account: l.Name,
			Data: map[string]any{"after": afterText(l.After)}}
		if l.Profile != "" {
			ev.Event, ev.Profile = events.AppAccessInactive, l.Profile
		}
		v.ev.Emit(ev)
	}
	if len(locked) > 0 {
		v.keys.kick() // what names the entries of the accounts is noted
	}
}

// afterText writes a limit as the configuration does: 2160h, 36h30m.
func afterText(d time.Duration) string {
	s := strings.TrimSuffix(d.String(), "0s")
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}
