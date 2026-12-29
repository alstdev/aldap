package main

// This file: the directory server of [migration] (server.mode =
// standalone, SPEC §26.2, §26.3). A generation reads it for the import
// and, until migration.capture_until, checks the passwords of moved users
// without an own password there. It is only read.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"aldap/internal/api"
	"aldap/internal/changes"
	"aldap/internal/config"
	"aldap/internal/directory"
	"aldap/internal/dirstate"
	"aldap/internal/ldapfilter"
	"aldap/internal/migrate"
	"aldap/internal/upstream"
	"aldap/internal/vault"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// migrationName names the server of [migration] in its events.
const migrationName = "migration"

// migration is the server of [migration] of a generation.
type migration struct {
	up      *upstream.Upstream
	src     *migrate.Source
	capture *migrate.Capture
}

// buildMigration builds the server of [migration]: only in server.mode =
// standalone, with url set and the own directory open.
func (d *daemon) buildMigration() error {
	m := d.cfg.Migration
	v := d.state.vault
	if d.cfg.Server.Mode != "standalone" || m.URL == "" || v == nil || v.dir == nil || v.pw == nil {
		return nil
	}
	pw, warns, err := d.opts.Secrets.Resolve(m.BindPasswordSource())
	if err != nil {
		return fmt.Errorf("migration.bind_password: %w", err)
	}
	for _, w := range warns {
		d.log.Warn("secret warning", "key", "migration.bind_password", "msg", w.Msg)
	}
	users, groups := m.Filters()
	uf, err := ldapfilter.Parse(users)
	if err != nil {
		return fmt.Errorf("migration.user_filter: %w", err)
	}
	gf, err := ldapfilter.Parse(groups)
	if err != nil {
		return fmt.Errorf("migration.group_filter: %w", err)
	}
	up, err := upstream.New(migrationName, m.Upstream(), pw.Reveal(), upstream.Options{Logger: d.log, Events: upstream.EventFunc(d.upstreamEvent), Metrics: d.state.metrics})
	if err != nil {
		return fmt.Errorf("migration: %w", err)
	}
	src := &migrate.Source{Server: up, URL: m.URL, Kind: m.Kind, BaseDN: m.BaseDN, Users: uf, Groups: gf, KeepTree: m.KeepTree, Map: m.Map}
	if !m.KeepTree {
		target := m.TargetOU
		src.TargetUnit = func() (string, error) { return v.unitByDN(target) }
	}
	// A day set in the panel takes precedence over capture_until.
	end, _ := m.CaptureEnd()
	capture := &migrate.Capture{Server: up, Kind: m.Kind, BaseDN: m.BaseDN, Users: uf, Until: func() time.Time { return v.pw.CaptureUntil(end) },
		SourceOf: v.dir.SourceOf, Vault: v.pw, Events: d.events, Logger: d.log, Now: v.now}
	d.migration = &migration{up: up, src: src, capture: capture}
	return nil
}

// importSource describes the server of [migration] of the generation for
// the Import page, nil without one. It never names the password.
func (d *daemon) importSource() *webapi.ImportSource {
	if d.migrationSource() == nil {
		return nil
	}
	m := d.cfg.Migration
	users, groups := m.Filters()
	out := &webapi.ImportSource{URL: m.URL, Kind: m.Kind, BaseDN: m.BaseDN, UserFilter: users, GroupFilter: groups, KeepTree: m.KeepTree}
	if !m.KeepTree {
		out.TargetOU = m.TargetOU
	}
	end, ok := m.CaptureEnd()
	if v := d.state.vault; v != nil && v.pw != nil {
		if stored, set, err := v.pw.CaptureOverride(); err == nil && set {
			end, ok, out.CaptureStored = stored, !stored.IsZero(), true
		}
	}
	if ok {
		end = end.UTC()
		out.CaptureUntil = &end
	}
	return out
}

// movedPasswords counts the users moved from another directory by their
// passwords here (SPEC §26.3).
func (c *controller) movedPasswords() (webapi.MovedPasswords, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return webapi.MovedPasswords{}, err
	}
	keys, err := v.pw.PasswordKeys()
	if err != nil {
		return webapi.MovedPasswords{}, vaultAPIError(err)
	}
	must, err := v.pw.MustChangeKeys()
	if err != nil {
		return webapi.MovedPasswords{}, vaultAPIError(err)
	}
	var out webapi.MovedPasswords
	for _, ca := range c.daemon().copyAccounts() {
		if !ca.moved {
			continue
		}
		out.Moved++
		switch key := ca.acct.Key(); {
		case !keys[key]:
			out.Without++
		case must[key]:
			out.Own++
			out.MustChange++
		default:
			out.Own++
		}
	}
	return out, nil
}

// keyCapture is the key of the end of keeping passwords at sign-in.
const keyCapture = "migration.capture_until"

// captureEnd is the end of keeping passwords at sign-in in force: the one
// kept in the store, else of cfg. A zero time means none are kept.
func captureEnd(cfg *config.Config, v *vaultState) time.Time {
	end, _ := cfg.Migration.CaptureEnd()
	if v == nil || v.pw == nil {
		return end
	}
	return v.pw.CaptureUntil(end)
}

// setCapture keeps the end of keeping passwords at sign-in in the store;
// nil returns it to capture_until. It needs a server in [migration]. An
// end later than the one in force is a critical change: it applies only
// with a request confirmed on the server (SPEC §42.8).
func (c *controller) setCapture(until *time.Time, by, ip string) error {
	c.cfgMu.Lock()
	defer c.cfgMu.Unlock()
	v, err := c.ownPasswords()
	if err != nil {
		return err
	}
	if c.daemon().migrationSource() == nil {
		return migrate.ErrNoSource
	}
	cfg := c.daemon().cfg
	next, _ := cfg.Migration.CaptureEnd()
	if until != nil {
		next = *until
	}
	if next.After(captureEnd(cfg, v)) && next.After(vaultClock()) {
		return fmt.Errorf("%w: a later end of keeping passwords at sign-in: put %s into a draft of the admin console and confirm the change on the server", api.ErrChangeRequired, keyCapture)
	}
	from, ferr := valueInForce(cfg, v, keyCapture)
	origin := changes.OriginConsole
	if until == nil {
		err, origin = v.pw.ResetCaptureUntil(), changes.OriginFile
	} else {
		err = v.pw.SetCaptureUntil(*until)
	}
	if err != nil {
		return vaultAPIError(err)
	}
	if to, err := valueInForce(cfg, v, keyCapture); err == nil && ferr == nil && to != from {
		v.logValues(by, ip, []changes.Change{valueChange(keyCapture, from, to, origin)})
	}
	return nil
}

// migrationSource returns the server of [migration] of the generation,
// nil without one.
func (d *daemon) migrationSource() *migrate.Source {
	if d == nil || d.migration == nil {
		return nil
	}
	return d.migration.src
}

// captureOf returns the capture of passwords of the generation, nil
// without one.
func (d *daemon) captureOf() *migrate.Capture {
	if d == nil || d.migration == nil {
		return nil
	}
	return d.migration.capture
}

// ldapCapture keeps passwords at the binds of applications.
type ldapCapture struct {
	c  *migrate.Capture
	up *upstream.Upstream
}

// Time implements vdir.Capturer.
func (x ldapCapture) Time() time.Duration { return captureTime(x.c, x.up) }

// captureTime is how long the server the people were moved from takes to
// check a password at most, as a rule: the requests of a check and one to
// spare; 0 while no password is kept.
func captureTime(c *migrate.Capture, up *upstream.Upstream) time.Duration {
	if !c.Running() {
		return 0
	}
	return requestsTime(up, migrate.CaptureRequests+1)
}

// Applies implements vdir.Capturer.
func (x ldapCapture) Applies(a *dirstate.Account) bool { return x.c.Applies(a.ID) }

// Capture implements vdir.Capturer.
func (x ldapCapture) Capture(ctx context.Context, a *dirstate.Account, password []byte, profile string) error {
	_, err := x.c.Check(ctx, a.ID, vaultAccount(*a), password, migrate.CaptureViaLDAP, profile)
	if errors.Is(err, migrate.ErrNotInSource) || errors.Is(err, vault.ErrHasPassword) {
		return fmt.Errorf("%w: %w", vdir.ErrNotCaptured, err)
	}
	return err
}

// capturer is the vdir.Capturer of the generation, nil without one.
func (d *daemon) capturer() vdir.Capturer {
	if c := d.captureOf(); c != nil {
		return ldapCapture{c: c, up: d.migration.up}
	}
	return nil
}

// unitByDN returns the entryUUID of the unit of the own directory with
// this DN: migration.target_ou.
func (v *vaultState) unitByDN(dn string) (string, error) {
	want, err := ldapfilter.ParseDN(dn)
	if err != nil {
		return "", fmt.Errorf("migration.target_ou: %w", err)
	}
	ous, err := v.dir.OUs()
	if err != nil {
		return "", err
	}
	for _, o := range ous {
		if got, err := ldapfilter.ParseDN(o.DN); err == nil && got.Equal(want) {
			return o.ID, nil
		}
	}
	return "", fmt.Errorf("migration.target_ou %s: create the unit first: %w", dn, directory.ErrNotFound)
}
