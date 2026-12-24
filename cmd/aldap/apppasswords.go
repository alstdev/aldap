package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/privacy"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// whatAppPassword is the log entry of a revoked password of an
// application (SPEC §27.6, §31.5).
const whatAppPassword = "app_password"

// appPasswordList lists the passwords of applications of an account for
// people: the title of the application and whether its profile still
// takes them (SPEC §31.5). Never a password or a hash.
func (d *daemon) appPasswordList(v *vaultState, key string) ([]api.UserAppPassword, error) {
	list, err := v.pw.AppPasswords(key)
	if err != nil {
		return nil, vaultAPIError(err)
	}
	out := make([]api.UserAppPassword, 0, len(list))
	for _, a := range list {
		u := api.UserAppPassword{Profile: a.Profile, Title: a.Profile, Kind: a.Kind, Set: a.Set, Unused: true, PasswordMarks: marksOf(a.Flags)}
		if p := d.cfg.Profiles[a.Profile]; p != nil {
			if p.Title != "" {
				u.Title = p.Title
			}
			u.Unused = !takesAppPasswords(p)
		}
		if !a.Last.IsZero() {
			last := a.Last
			u.Last = &last
		}
		out = append(out, u)
	}
	return out, nil
}

// marksOf is the API form of the marks of a password (SPEC §31.9).
func marksOf(f vault.Flags) api.PasswordMarks {
	return api.PasswordMarks{Breached: f.Breached, Required: f.Required}
}

// takesAppPasswords tells that a profile takes passwords of applications.
func takesAppPasswords(p *config.Profile) bool {
	return p.Auth == "local" && p.Password != "" && p.Password != config.PasswordMain
}

// UserAppPasswords implements api.Vault: also for an account that left
// the copies, whose records stay until they are revoked or erased.
func (c *controller) UserAppPasswords(_ context.Context, account string) ([]api.UserAppPassword, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return nil, err
	}
	d := c.daemon()
	ca, err := d.findListedAccount(account)
	if err != nil {
		return nil, err
	}
	return d.appPasswordList(v, ca.acct.Key())
}

// UserAppPasswordRevoke implements api.Vault and webapi.Panel: profile ""
// revokes every password of applications of the account. A revocation
// only stops sign-ins, so the roles operator and admin may revoke the
// passwords of any account (SPEC §31.5), also of one that left the copies.
func (c *controller) UserAppPasswordRevoke(ctx context.Context, account, profile, by string) (int, error) {
	v, err := c.ownPasswords()
	if err != nil {
		return 0, err
	}
	d := c.daemon()
	ca, err := d.findListedAccount(account)
	if err != nil {
		return 0, err
	}
	a := vaultAccount(ca.acct)
	n := 1
	if profile = strings.TrimSpace(profile); profile == "" {
		n, err = v.pw.RevokeAppPasswords(a, by)
	} else {
		err = v.pw.RevokeAppPassword(a, profile, by)
	}
	switch {
	case errors.Is(err, vault.ErrNotFound):
		return 0, fmt.Errorf("password of the application %q of %q: %w", profile, ca.acct.Name(), api.ErrNotFound)
	case err != nil:
		return 0, vaultAPIError(err)
	}
	if n > 0 {
		d.recordData(ctx, ca.acct.Key(), privacy.LogEntry{Action: privacy.ActDelete, What: []string{whatAppPassword}})
	}
	return n, nil
}

// portalApps lists the applications of the person that take a password
// of their own, in the order of the configuration (SPEC §31.4).
func portalApps(v *vaultState, u *portalUser) ([]webapi.PortalAppPassword, error) {
	list, err := v.pw.AppPasswords(u.acct.Key())
	if err != nil {
		return nil, vaultAPIError(err)
	}
	own, err := v.ownConfirms(u.acct.Key())
	if err != nil {
		return nil, err
	}
	have := make(map[string]vault.AppPassword, len(list))
	for _, a := range list {
		have[a.Profile] = a
	}
	var out []webapi.PortalAppPassword
	for _, sp := range u.profiles {
		if !takesAppPasswords(sp.cfg) {
			continue
		}
		p := webapi.PortalAppPassword{Profile: sp.name, Title: sp.name, Mode: sp.cfg.AppPassword}
		_, set := have[sp.name]
		p.Main, p.MainUntil = v.mainOf(sp, own, set)
		if set {
			_, p.RevokedUntil = v.mainOf(sp, own, false)
		}
		p.Only = p.Main != webapi.MainOwn && p.Main != webapi.MainDirectory
		if sp.cfg.Title != "" {
			p.Title = sp.cfg.Title
		}
		if p.Mode == "" {
			p.Mode = config.AppPasswordGenerated
		}
		if a, ok := have[sp.name]; ok {
			set := a.Set
			p.Set = &set
			p.PasswordExpires, p.Age = v.ageOf(vault.AgeApp(sp.name), set)
			p.PasswordMarks = marksOf(a.Flags)
			if !a.Last.IsZero() {
				last := a.Last
				p.Last = &last
			}
		}
		out = append(out, p)
	}
	return out, nil
}

// mainOf tells which password besides that of the application the profile
// takes from the person (PortalAppPassword.Main), as a bind decides it
// (vdir.Directory.fromDirectory and lacksPassword): the own one; in the
// transition period the password of the directory while the person has
// none the application takes. set reports a password of the application:
// it ends the use of the password of the directory, except where the
// application takes either password and asks for no second factor.
func (v *vaultState) mainOf(sp *servedProfile, own, set bool) (string, *time.Time) {
	either := sp.cfg.Password != config.PasswordPerProfile
	if own && either {
		return webapi.MainOwn, nil
	}
	plain := either && !config.HasSecondFactor(sp.cfg.SecondFactor)
	if plain || !set && v.directoryPage() {
		if until := v.transitionUntil(sp.name, sp.cfg); !until.IsZero() && v.now().Before(until) {
			return webapi.MainDirectory, &until
		}
	}
	if either {
		return webapi.MainMissing, nil
	}
	return "", nil
}

// portalApp returns the profile of the person that takes a password of
// its own: api.ErrNotFound for any other name, so a changed request
// reaches no other application.
func portalApp(u *portalUser, profile string) (*config.Profile, error) {
	for _, sp := range u.profiles {
		if sp.name == profile && takesAppPasswords(sp.cfg) {
			return sp.cfg, nil
		}
	}
	return nil, fmt.Errorf("application %q: %w", profile, api.ErrNotFound)
}

// portalAppStep resolves the person and the application, checks that the
// application sets its passwords the way of mode ("" for any) and
// confirms the step with the current password and code.
func (c *controller) portalAppStep(ctx context.Context, key, profile, mode, current, code string) (*vaultState, vault.Account, func() error, error) {
	v, u, err := c.portalSelf(key)
	if err != nil {
		return nil, vault.Account{}, nil, err
	}
	p, err := portalApp(u, profile)
	if err != nil {
		return nil, vault.Account{}, nil, err
	}
	if have := cmp.Or(p.AppPassword, config.AppPasswordGenerated); mode != "" && have != mode {
		return nil, vault.Account{}, nil, fmt.Errorf("%w: the application %q takes a password made %s", api.ErrBadRequest, profile, have)
	}
	confirm, err := c.confirmSelf(ctx, v, u, current, code)
	if err != nil {
		return nil, vault.Account{}, nil, err
	}
	if confirm == nil {
		confirm = func() error { return nil }
	}
	return v, c.daemon().passwordAccount(u.acct), confirm, nil
}

// PortalAppPasswordGenerate implements webapi.Portal.
func (c *controller) PortalAppPasswordGenerate(ctx context.Context, key, profile, current, code string) (string, error) {
	v, a, confirm, err := c.portalAppStep(ctx, key, profile, config.AppPasswordGenerated, current, code)
	if err != nil {
		return "", err
	}
	if err := confirm(); err != nil {
		return "", err
	}
	pw, err := v.pw.GenerateAppPassword(ctx, a, profile)
	if err != nil {
		return "", portalError(err)
	}
	return pw, nil
}

// PortalAppPasswordSet implements webapi.Portal: the code is used up only
// for a password that passed every rule.
func (c *controller) PortalAppPasswordSet(ctx context.Context, key, profile, current, code, password string) error {
	v, a, confirm, err := c.portalAppStep(ctx, key, profile, config.AppPasswordOwn, current, code)
	if err != nil {
		return err
	}
	if err := v.notDirectoryPassword(key, current, password); err != nil {
		return err
	}
	return portalError(v.pw.SetAppPassword(ctx, a, profile, []byte(password), confirm))
}

// PortalAppPasswordRevoke implements webapi.Portal.
func (c *controller) PortalAppPasswordRevoke(ctx context.Context, key, profile, current, code string) error {
	v, a, confirm, err := c.portalAppStep(ctx, key, profile, "", current, code)
	if err != nil {
		return err
	}
	// The code is used up only for a password there is to revoke.
	switch has, err := v.pw.HasApp(a.Key, profile); {
	case err != nil:
		return portalError(err)
	case !has:
		return fmt.Errorf("password of the application %q: %w", profile, api.ErrNotFound)
	}
	if err := confirm(); err != nil {
		return err
	}
	err = v.pw.RevokeAppPassword(a, profile, a.Name)
	if errors.Is(err, vault.ErrNotFound) {
		return fmt.Errorf("password of the application %q: %w", profile, api.ErrNotFound)
	}
	return portalError(err)
}
