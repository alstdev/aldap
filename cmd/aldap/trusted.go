package main

// This file: trusted systems (SPEC §36.3, §36.7): the tokens of the API
// that show people their requests to confirm sign-ins and pass their
// answers on, how such a system names a person, and the connections people
// make with a code of the user page (internal/pairing).

import (
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/pairing"
	"aldap/internal/vdir"
)

// configureSystems follows the tokens of cfg: the systems people connect
// with a code are the ones named there now, and the others lose their
// connections.
func (v *vaultState) configureSystems(cfg *config.Config) {
	names := []string{}
	for _, t := range cfg.ApprovalTokens() {
		if t.Identify() == config.IdentifyPairing {
			names = append(names, t.Name)
		}
	}
	v.pairedNames.Store(&names)
	v.keepSystems()
}

// keepSystems ends the connections of the systems that left the
// configuration. With the store locked it waits for the unlock.
func (v *vaultState) keepSystems() {
	names := v.pairedNames.Load()
	if names == nil || v.st.Locked() {
		return
	}
	if err := v.systems.Keep(*names); err != nil {
		v.logger().Error("connections of systems no longer in the configuration not removed", "err", err)
	}
}

// answerChannels returns where the person of an account may answer about
// the profile now (vdir.ApprovalOptions.Channels): the user page with 2FA
// connected, and the systems of approve_by that can name the person.
func (d *daemon) answerChannels(p *config.Profile) func(key string) ([]string, error) {
	v := d.state.vault
	return func(key string) ([]string, error) {
		var out []string
		var u *portalUser
		for _, ch := range p.ApproveBy {
			name, system := strings.CutPrefix(ch, config.ChannelAPI)
			if !system {
				enrolled, err := v.twofa.TOTPEnrolled(key)
				if err != nil {
					return nil, err
				}
				if enrolled {
					out = append(out, ch)
				}
				continue
			}
			t := d.cfg.ApprovalToken(name)
			if t == nil || !t.Decides() {
				continue
			}
			if u == nil {
				if u = d.portalByKey(key); u == nil {
					continue
				}
			}
			who, err := d.knownAs(v, t, u)
			if err != nil {
				return nil, err
			}
			if who != "" {
				out = append(out, ch)
			}
		}
		return out, nil
	}
}

// knownAs is the value by which the trusted system t names the person u:
// empty when the system cannot name them. A name or an address several
// accounts share names nobody.
func (d *daemon) knownAs(v *vaultState, t *config.APIToken, u *portalUser) (string, error) {
	key := u.acct.Key()
	switch t.Identify() {
	case config.IdentifyLogin:
		if x := d.portalByName(u.acct.SAM); x == nil || x.acct.Key() != key {
			return "", nil
		}
		return u.acct.SAM, nil
	case config.IdentifyMail:
		mail := d.mailOf(u)
		if x := d.portalByMail(mail); x == nil || x.acct.Key() != key {
			return "", nil
		}
		return mail, nil
	case config.IdentifyPairing:
		connected, err := v.pairedWith(key, t.Name)
		if err != nil || !connected {
			return "", err
		}
	}
	return accountID(u.acct), nil
}

// pairedWith reports whether the person connected the system with the 2FA
// in force.
func (v *vaultState) pairedWith(key, system string) (bool, error) {
	list, err := v.connectionsOf(key)
	return slices.ContainsFunc(list, func(c pairing.Connection) bool { return c.System == system }), err
}

// samePerson reports whether typed names the person known: account names,
// addresses and GUIDs are compared without case, a value of id_attribute
// exactly.
func samePerson(t *config.APIToken, u *portalUser, known, typed string) bool {
	if known == "" {
		return false
	}
	if by := t.Identify(); by != config.IdentifyLogin && by != config.IdentifyMail && u.acct.GUID == "" {
		return known == typed
	}
	return strings.EqualFold(known, typed)
}

// personBy finds the person the system t names; nil when it names nobody.
func (d *daemon) personBy(v *vaultState, t *config.APIToken, person string) (*portalUser, error) {
	var found []*portalUser
	switch t.Identify() {
	case config.IdentifyLogin:
		found = append(found, d.portalByName(person))
	case config.IdentifyMail:
		found = append(found, d.portalByMail(person))
	default:
		if guid := guidOf(person); guid != "" {
			found = append(found, d.portalByKey(dirstate.AccountKey(guid, "")))
		}
		found = append(found, d.portalByKey(dirstate.IDKey(person)))
	}
	for _, u := range found {
		if u == nil {
			continue
		}
		known, err := d.knownAs(v, t, u)
		if err != nil {
			return nil, err
		}
		if samePerson(t, u, known, person) {
			return u, nil
		}
	}
	return nil, nil
}

// guidOf returns the bytes of an objectGUID written as a UUID
// (dirstate.GUIDString); empty for anything else.
func guidOf(s string) string {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return ""
	}
	b, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(b) != 16 {
		return ""
	}
	// The first three groups are written in the other byte order.
	return string([]byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]})
}

// portalByMail finds the one account with the mail address.
func (d *daemon) portalByMail(mail string) *portalUser {
	mail = strings.TrimSpace(mail)
	if mail == "" {
		return nil
	}
	if x := d.state.vault.ownIndex(); x != nil {
		a, ok := x.withMail(mail)
		return d.ownPortalUser(a, ok)
	}
	found := d.portalUsers(func(data any) []dirstate.Account { return vdir.ReplicaAccountsWithMail(data, mail) })
	if len(found) != 1 {
		return nil
	}
	return &found[0]
}

// withMail finds the one account with the mail address.
func (x *ownIndex) withMail(mail string) (dirstate.Account, bool) {
	at := slices.DeleteFunc(slices.Clone(x.byName[strings.ToLower(mail)]), func(i int) bool { return !strings.EqualFold(x.accts[i].UPN, mail) })
	if len(at) != 1 {
		return dirstate.Account{}, false
	}
	return x.accts[at[0]], true
}

// mailOf is the mail address of the person: that of the own directory, or
// the first one a directory copy keeps.
func (d *daemon) mailOf(u *portalUser) string {
	if d.state.vault.ownIndex() != nil {
		return u.acct.UPN // ownAccount
	}
	return d.copied(u, "mail")
}

// copied is the first value of an attribute of the person in the directory
// copies of their applications.
func (d *daemon) copied(u *portalUser, name string) string {
	for _, sp := range u.profiles {
		data, _ := d.copyOf(sp.name)
		for _, a := range vdir.ReplicaUserFields(data, u.acct.Key(), []string{name}) {
			if a.Values[0] != "" {
				return a.Values[0]
			}
		}
	}
	return ""
}

// nameOf is the name of the person for people.
func (d *daemon) nameOf(v *vaultState, u *portalUser) (string, error) {
	e, ok, err := portalEntry(v, u)
	switch {
	case err != nil:
		return "", err
	case ok && e.DisplayName != "":
		return e.DisplayName, nil
	case ok:
		return e.CN, nil
	}
	if n := d.copied(u, "displayName"); n != "" {
		return n, nil
	}
	return d.copied(u, "cn"), nil
}

// systemPerson is the person as the token t lets the system know them.
func (d *daemon) systemPerson(v *vaultState, t *config.APIToken, u *portalUser, person string) (api.SystemPerson, error) {
	out := api.SystemPerson{Person: person}
	for _, f := range t.Fields {
		switch f {
		case config.FieldLogin:
			out.Login = u.acct.Name()
		case config.FieldMail:
			out.Mail = d.mailOf(u)
		case config.FieldName:
			var err error
			if out.Name, err = d.nameOf(v, u); err != nil {
				return out, err
			}
		}
	}
	return out, nil
}

// trustedSystem returns the token of the system and the store its calls
// need.
func (c *controller) trustedSystem(system string) (*daemon, *vaultState, *config.APIToken, error) {
	v, err := c.accountStore()
	if err != nil {
		return nil, nil, nil, err
	}
	d := c.daemon()
	t := d.cfg.ApprovalToken(system)
	switch {
	case t == nil:
		// The configuration changed while the call came in.
		return nil, nil, nil, fmt.Errorf("trusted system: %w", api.ErrNotFound)
	case d.portalMoving(v):
		return nil, nil, nil, errKeysMoving
	}
	return d, v, t, nil
}

// titleOf is the name of an application for people.
func (d *daemon) titleOf(profile string) string {
	if p := d.cfg.Profiles[profile]; p != nil && p.Title != "" {
		return p.Title
	}
	return profile
}

// ApprovalsChanged implements api.TrustedSystems.
func (c *controller) ApprovalsChanged() <-chan struct{} {
	if v := c.daemon().state.vault; v != nil {
		return v.approvals.Changed()
	}
	return nil
}

// SystemApprovals implements api.TrustedSystems.
func (c *controller) SystemApprovals(system string) ([]api.SystemApproval, error) {
	d, v, t, err := c.trustedSystem(system)
	if err != nil {
		return nil, err
	}
	by := config.ChannelAPI + t.Name
	var out []api.SystemApproval
	for _, r := range v.approvals.All() {
		u := d.portalByKey(r.Key)
		if u == nil {
			continue
		}
		person, err := d.knownAs(v, t, u)
		if err != nil {
			return nil, vaultAPIError(err)
		}
		if person == "" {
			continue
		}
		a := api.SystemApproval{ID: r.ID, Profile: r.Profile, Title: d.titleOf(r.Profile), ClientIP: r.IP, Requested: r.At.UTC(), Expires: r.Until.UTC(),
			Decide: t.Decides() && slices.Contains(r.By, by) && d.takesAnswer(r.Profile, by)}
		if a.SystemPerson, err = d.systemPerson(v, t, u, person); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, nil
}

// takesAnswer reports whether the application takes answers from the
// channel now.
func (d *daemon) takesAnswer(profile, channel string) bool {
	p := d.cfg.Profiles[profile]
	return p != nil && p.Approval() && p.TakesAnswer(channel)
}

// Causes of approval_refused.
const (
	refusedApplication = "application"
	refusedPerson      = "person"
)

// answerRefused reports an answer of a system that was not taken.
func (d *daemon) answerRefused(id, account, profile, by, cause string) error {
	data := map[string]any{"by": by, "cause": cause}
	if id != "" {
		data["id"] = id
	}
	d.state.Emit(events.Event{Event: events.ApprovalRefused, Level: events.LevelMedium, Account: account, Profile: profile, Data: data})
	if cause == refusedPerson {
		return api.ErrNotPerson
	}
	return api.ErrNotTaken
}

// SystemAnswer implements api.TrustedSystems: the application must name the
// system in approve_by, and the person the system named must be the one of
// the request (SPEC §36.3).
func (c *controller) SystemAnswer(system, id, person string, dec approve.Decision) error {
	d, v, t, err := c.trustedSystem(system)
	if err != nil {
		return err
	}
	gone := fmt.Errorf("request to confirm a sign-in: %w", api.ErrNotFound)
	r, err := v.approvals.Get(id)
	if err != nil {
		return gone
	}
	by := config.ChannelAPI + t.Name
	if !t.Decides() || !d.takesAnswer(r.Profile, by) {
		return d.answerRefused(r.ID, r.Account, r.Profile, by, refusedApplication)
	}
	u, known := d.portalByKey(r.Key), ""
	if u != nil {
		if known, err = d.knownAs(v, t, u); err != nil {
			return vaultAPIError(err)
		}
	}
	if u == nil || !samePerson(t, u, known, person) {
		return d.answerRefused(r.ID, r.Account, r.Profile, by, refusedPerson)
	}
	_, err = v.approvals.Decide(id, r.Key, dec, by)
	switch {
	case errors.Is(err, approve.ErrChannel):
		// Asked before the application named the system, or before the
		// person connected it.
		return d.answerRefused(r.ID, r.Account, r.Profile, by, refusedApplication)
	case errors.Is(err, approve.ErrGone):
		return gone
	}
	return err
}

// SystemWindow implements api.TrustedSystems (SPEC §36.5).
func (c *controller) SystemWindow(system, profile, person string, open bool) (api.SystemWindow, error) {
	d, v, t, err := c.trustedSystem(system)
	if err != nil {
		return api.SystemWindow{}, err
	}
	p := d.cfg.Profiles[profile]
	if p == nil || !p.Ahead() {
		return api.SystemWindow{}, fmt.Errorf("sign-in opened ahead in application %q: %w", profile, api.ErrNotFound)
	}
	by := config.ChannelAPI + t.Name
	if !t.Decides() || !p.TakesAnswer(by) {
		return api.SystemWindow{}, d.answerRefused("", "", profile, by, refusedApplication)
	}
	u, err := d.personBy(v, t, person)
	if err != nil {
		return api.SystemWindow{}, vaultAPIError(err)
	}
	if u == nil || !d.portalAllowed(v, &u.acct) || !slices.ContainsFunc(u.profiles, func(sp *servedProfile) bool { return sp.name == profile }) {
		return api.SystemWindow{}, d.answerRefused("", "", profile, by, refusedPerson)
	}
	key := u.acct.Key()
	if !open {
		if err := v.approvals.CloseWindow(key, profile); err != nil {
			return api.SystemWindow{}, fmt.Errorf("open sign-in: %w", api.ErrNotFound)
		}
		return api.SystemWindow{}, nil
	}
	w, err := v.approvals.OpenWindow(key, u.acct.Name(), profile, by, p.ApproveAhead.D())
	switch {
	case errors.Is(err, approve.ErrPaused):
		return api.SystemWindow{}, api.ErrApprovalsPaused
	case err != nil:
		return api.SystemWindow{}, api.ErrUnavailable // the core stops
	}
	return api.SystemWindow{Profile: profile, Title: d.titleOf(profile), Person: person, Until: w.Until.UTC()}, nil
}

// SystemPair implements api.TrustedSystems: the code connects the system
// only to an account that may use the page now, with the 2FA the code was
// confirmed with.
func (c *controller) SystemPair(system, code string) (api.SystemPerson, error) {
	d, v, t, err := c.trustedSystem(system)
	if err != nil {
		return api.SystemPerson{}, err
	}
	if t.Identify() != config.IdentifyPairing {
		return api.SystemPerson{}, api.ErrNoPairing
	}
	var u *portalUser
	_, err = v.systems.Redeem(t.Name, code, func(a pairing.Account, made time.Time) error {
		x, enrolled, err := v.twofa.TOTPOf(a.Key)
		if err != nil {
			return err
		}
		u = d.portalByKey(a.Key)
		if !enrolled || made.Before(x.Enrolled) || u == nil || !d.portalAllowed(v, &u.acct) {
			return pairing.ErrCode
		}
		return nil
	})
	switch {
	case errors.Is(err, pairing.ErrCode):
		return api.SystemPerson{}, api.ErrPairingCode
	case err != nil:
		return api.SystemPerson{}, vaultAPIError(err)
	}
	return d.systemPerson(v, t, u, accountID(u.acct))
}
