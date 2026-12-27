package main

// This file: the trusted systems as the person sees them (SPEC §36.7): the
// list on the user page, the code that connects one, the end of a
// connection, and the systems in the notice, the register and the copy of
// data (SPEC §27).

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/pairing"
	"aldap/internal/privacy"
	"aldap/internal/vault"
	"aldap/internal/webapi"
)

// portalSystems lists the trusted systems that see the requests of the
// person, and those the person may connect: none for a person whose
// applications ask for no approval.
func (d *daemon) portalSystems(v *vaultState, u *portalUser) ([]webapi.PortalSystem, error) {
	if !u.asked() {
		return nil, nil
	}
	key := u.acct.Key()
	var out []webapi.PortalSystem
	var connected []pairing.Connection
	read := false
	for _, t := range d.cfg.ApprovalTokens() {
		s := webapi.PortalSystem{Name: t.Name, Decides: t.Decides() && u.answersIn(config.ChannelAPI+t.Name), Fields: slices.Clone(t.Fields)}
		switch t.Identify() {
		case config.IdentifyLogin, config.IdentifyMail:
			if !slices.Contains(s.Fields, t.Identify()) {
				s.Fields = append(s.Fields, t.Identify())
			}
		case config.IdentifyPairing:
			if accountID(u.acct) == "" {
				continue
			}
			if !read {
				list, err := v.connectionsOf(key)
				if err != nil {
					return nil, vaultAPIError(err)
				}
				connected, read = list, true
			}
			s.Pairs = true
			if i := slices.IndexFunc(connected, func(c pairing.Connection) bool { return c.System == t.Name }); i >= 0 {
				since := connected[i].Since.UTC()
				s.Since = &since
			}
		}
		if !s.Pairs {
			who, err := d.knownAs(v, t, u)
			if err != nil {
				return nil, vaultAPIError(err)
			}
			if who == "" {
				continue
			}
		}
		slices.Sort(s.Fields)
		out = append(out, s)
	}
	return out, nil
}

// asked reports whether an application of the person asks for approvals.
func (u *portalUser) asked() bool {
	return slices.ContainsFunc(u.profiles, func(sp *servedProfile) bool { return sp.cfg.Approval() })
}

// answersIn reports whether an application of the person takes answers from
// the channel.
func (u *portalUser) answersIn(channel string) bool {
	return slices.ContainsFunc(u.profiles, func(sp *servedProfile) bool { return sp.cfg.Approval() && sp.cfg.TakesAnswer(channel) })
}

// connectionsOf lists the systems the person connected with the 2FA in
// force.
func (v *vaultState) connectionsOf(key string) ([]pairing.Connection, error) {
	t, enrolled, err := v.twofa.TOTPOf(key)
	if err != nil {
		return nil, err
	}
	if !enrolled {
		t.Enrolled = time.Time{}
	}
	return v.systems.List(key, t.Enrolled)
}

// PortalSystemCode implements webapi.Portal: a fresh code of the 2FA makes
// the code of the connection.
func (c *controller) PortalSystemCode(key, system, code string) (webapi.PairingCode, error) {
	v, u, err := c.portalPerson(key)
	if err != nil {
		return webapi.PairingCode{}, err
	}
	t := c.daemon().cfg.ApprovalToken(system)
	if t == nil || t.Identify() != config.IdentifyPairing || !u.asked() || accountID(u.acct) == "" {
		return webapi.PairingCode{}, fmt.Errorf("system %q: %w", system, api.ErrNotFound)
	}
	switch state, err := v.twofa.CheckTOTP(key, code); {
	case errors.Is(err, vault.ErrNotFound):
		return webapi.PairingCode{}, webapi.ErrNoTOTP
	case err != nil:
		return webapi.PairingCode{}, vaultAPIError(err)
	case state != vault.CodeGood:
		return webapi.PairingCode{}, codeRefusal(state)
	}
	out, until, err := v.systems.Issue(pairing.Account{Key: key, Name: u.acct.Name()}, t.Name)
	if err != nil {
		return webapi.PairingCode{}, err
	}
	return webapi.PairingCode{Code: pairing.Format(out), Expires: until.UTC()}, nil
}

// PortalSystemDisconnect implements webapi.Portal.
func (c *controller) PortalSystemDisconnect(key, system string) error {
	v, _, err := c.portalPerson(key)
	if err != nil {
		return err
	}
	if err := v.systems.Disconnect(key, system); errors.Is(err, pairing.ErrNotConnected) {
		return fmt.Errorf("system %q: %w", system, api.ErrNotFound)
	} else if err != nil {
		return vaultAPIError(err)
	}
	return nil
}

// toldFields are what the system of a token is told about a person, for
// the documents of the personal data section: what it knows the person by,
// then its fields.
func toldFields(t *config.APIToken) []string {
	by := privacy.SystemID
	switch t.Identify() {
	case config.IdentifyLogin:
		by = privacy.SystemLogin
	case config.IdentifyMail:
		by = privacy.SystemMail
	}
	out := []string{by}
	for _, f := range []string{privacy.SystemLogin, privacy.SystemName, privacy.SystemMail} {
		if f != by && slices.Contains(t.Fields, f) {
			out = append(out, f)
		}
	}
	return out
}

// systemsOf lists the trusted systems for the notice and the register, by
// name.
func systemsOf(cfg *config.Config) []privacy.System {
	tokens := cfg.ApprovalTokens()
	out := make([]privacy.System, 0, len(tokens))
	for _, t := range tokens {
		if cfg.Closed(config.RecipientToken, t.Name) != "" {
			continue
		}
		out = append(out, privacy.System{Name: t.Name, Fields: toldFields(t), Paired: t.Identify() == config.IdentifyPairing})
	}
	slices.SortFunc(out, func(a, b privacy.System) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// copySystems lists the trusted systems that show the person of key the
// requests, for the copy of data (SPEC §27.3, §36.4).
func (d *daemon) copySystems(v *vaultState, key string, out *privacy.CopyData) error {
	u := d.portalByKey(key)
	if u == nil {
		return nil // no access: no requests either
	}
	list, err := d.portalSystems(v, u)
	if err != nil {
		return err
	}
	for i := range list {
		if s := &list[i]; !s.Pairs || s.Since != nil {
			out.Systems = append(out.Systems, privacy.CopySystem{Name: s.Name, Fields: toldFields(d.cfg.ApprovalToken(s.Name)), Since: s.Since})
		}
	}
	return nil
}
