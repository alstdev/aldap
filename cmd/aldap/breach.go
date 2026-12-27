package main

// This file: the journal of data breaches (SPEC §27.10), the register of
// processing (SPEC §27.7) and the compliance page (SPEC §27.8),
// served to both APIs.

import (
	"context"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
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
	cb.Forwarded = c.daemon().cfg.ForwardsEvents()
	for _, r := range c.daemon().cfg.Recipients() {
		if r.Problem != "" {
			cb.Closed++
		}
	}
	if v := c.daemon().state.vault; v != nil {
		cb.Readers, _ = c.daemon().noticeReaders(v)
		cb.Backup, cb.ShortLogs = v.bk.compliance(), v.signinDays() < config.DefaultSigninHistoryDays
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
func (v *vaultState) remindBreaches(p *privacy.Service) {
	if err := p.RemindBreaches(); err != nil {
		v.logger().Warn("reminders of data breaches not sent", "err", err)
	}
}

// termAlerts tells of the open data requests and data breaches whose term is
// near or over. A locked store has an alert of its own.
func (d *daemon) termAlerts() []api.Alert {
	v := d.state.vault
	if v == nil || v.st.Locked() {
		return nil
	}
	p := v.section()
	if p == nil {
		return nil
	}
	requests, breaches, err := p.Near()
	if err != nil {
		d.log.Warn("terms of data requests and data breaches not read", "err", err)
		return nil
	}
	var out []api.Alert
	if requests.Count > 0 {
		out = append(out, api.Alert{Since: requests.Since, Reason: api.TermsRequests, Object: requests.Next.Format(privacy.DateLayout), Accounts: requests.Count})
	}
	if breaches.Count > 0 {
		out = append(out, api.Alert{Since: breaches.Since, Reason: api.TermsBreaches, Object: breaches.Next.UTC().Format(time.RFC3339), Accounts: breaches.Count})
	}
	return out
}
