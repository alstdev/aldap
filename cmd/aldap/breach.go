package main

// This file: the journal of data breaches (SPEC §27.10), the register of
// processing (SPEC §27.7) and the compliance page (SPEC §27.8) of
// server.mode = vault or standalone, served to both APIs.

import (
	"context"
	"strings"

	"aldap/internal/api"
	"aldap/internal/privacy"
)

// Breaches implements api.Privacy and webapi.Privacy.
func (c *controller) Breaches(context.Context) (api.Breaches, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.Breaches{}, err
	}
	all, err := p.Breaches()
	if err != nil {
		return api.Breaches{}, privacyAPIError(err)
	}
	if all == nil {
		all = []privacy.Breach{}
	}
	return api.Breaches{Items: all}, nil
}

// Breach implements api.Privacy and webapi.Privacy.
func (c *controller) Breach(_ context.Context, id string) (privacy.Breach, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.Breach{}, err
	}
	b, err := p.Breach(id)
	return b, privacyAPIError(err)
}

// CreateBreach implements api.Privacy and webapi.Privacy.
func (c *controller) CreateBreach(_ context.Context, f privacy.BreachFacts, by string) (privacy.Breach, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.Breach{}, err
	}
	b, err := p.CreateBreach(f, by)
	return b, privacyAPIError(err)
}

// PatchBreach implements api.Privacy and webapi.Privacy: the changes
// and, with a summary, the closing in one step.
func (c *controller) PatchBreach(_ context.Context, id string, in api.BreachPatch, by string) (privacy.Breach, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.Breach{}, err
	}
	b, err := p.PatchBreach(id, in.BreachEdit, in.Summary, by)
	return b, privacyAPIError(err)
}

// registerBasis lists the administrators of the console with their
// roles, the emergency administrator included.
func (c *controller) registerBasis() (privacy.RegisterBasis, error) {
	admins, err := c.Admins()
	if err != nil {
		return privacy.RegisterBasis{}, err
	}
	out := privacy.RegisterBasis{Admins: make([]privacy.RegisterAdmin, 0, len(admins))}
	for _, a := range admins {
		out.Admins = append(out.Admins, privacy.RegisterAdmin{Account: a.Account, Role: a.Role})
	}
	if e := strings.TrimSpace(c.daemon().cfg.Web.Admin.EmergencyUser); e != "" {
		out.Admins = append(out.Admins, privacy.RegisterAdmin{Account: e, Role: privacy.RoleEmergency})
	}
	return out, nil
}

// Register implements api.Privacy and webapi.Privacy.
func (c *controller) Register(ctx context.Context, lang, by string) ([]byte, error) {
	p, err := c.privacyService()
	if err != nil {
		return nil, err
	}
	rb, err := c.registerBasis()
	if err != nil {
		return nil, err
	}
	out, err := p.ExportRegister(ctx, lang, rb, by)
	return out, privacyAPIError(err)
}

// Compliance implements api.Privacy and webapi.Privacy.
func (c *controller) Compliance(ctx context.Context) (api.Compliance, error) {
	p, err := c.privacyService()
	if err != nil {
		return api.Compliance{}, err
	}
	rb, err := c.registerBasis()
	if err != nil {
		return api.Compliance{}, err
	}
	cb := privacy.ComplianceBasis{RegisterBasis: rb, BreachedCheck: c.daemon().cfg.Vault.Policy.BreachedCheck != "off"}
	if v := c.daemon().state.vault; v != nil {
		cb.Backup = v.bk.compliance()
	}
	items, err := p.Compliance(ctx, cb)
	if err != nil {
		return api.Compliance{}, privacyAPIError(err)
	}
	return api.Compliance{Items: items}, nil
}

// MarkBackup implements api.Privacy and webapi.Privacy.
func (c *controller) MarkBackup(_ context.Context, by string) (privacy.Mark, error) {
	p, err := c.privacyService()
	if err != nil {
		return privacy.Mark{}, err
	}
	m, err := p.MarkBackup(by)
	return m, privacyAPIError(err)
}

// remindBreaches sends the reminders of the open data breaches.
func (v *vaultState) remindBreaches() {
	if err := v.priv.RemindBreaches(); err != nil {
		v.logger().Warn("reminders of data breaches not sent", "err", err)
	}
}
