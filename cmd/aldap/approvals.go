package main

// This file: the requests of people to confirm their own sign-ins (SPEC
// §36.1–§36.3) for the applications, the user page, the console and the
// API. The queue lives in memory (internal/approve).

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// configureApprovals follows [approve] of cfg.
func (v *vaultState) configureApprovals(cfg *config.Config) {
	a := cfg.Approve
	v.approvals.Configure(approve.Settings{UnansweredLimit: a.UnansweredLimit, DeniedLimit: a.DeniedLimit, Pause: a.Pause.D()})
}

// approvalsOf gives a profile that asks people to confirm sign-ins the
// queue of the requests (SPEC §36); nil for the others.
func (d *daemon) approvalsOf(p *config.Profile) *vdir.ApprovalOptions {
	if p == nil || !p.Approval() {
		return nil
	}
	return &vdir.ApprovalOptions{Queue: d.state.vault.approvals, By: []string{approve.ByPortal}, Timeout: d.cfg.ApproveTimeoutOf(p)}
}

// asksApproval reports whether an application asks people to confirm their
// sign-ins.
func (d *daemon) asksApproval() bool {
	for _, p := range d.cfg.Profiles {
		if p.Mode == "proxy" && p.Approval() {
			return true
		}
	}
	return false
}

// mayAnswer reports whether a session of the account that passed a 2FA
// code at since may answer: the code was that of the 2FA in force. A
// session from before a reset of the 2FA answers nothing, even when the
// person connected it again.
func (v *vaultState) mayAnswer(key string, since time.Time) (bool, error) {
	if since.IsZero() {
		return false, nil
	}
	t, enrolled, err := v.twofa.TOTPOf(key)
	if err != nil {
		return false, vaultAPIError(err)
	}
	return enrolled && !since.Before(t.Enrolled), nil
}

// PortalApprovals implements webapi.Portal.
func (c *controller) PortalApprovals(key string, since time.Time) (webapi.PortalApprovals, error) {
	v, u, err := c.portalPerson(key)
	if err != nil {
		return webapi.PortalApprovals{}, err
	}
	if !slices.ContainsFunc(u.profiles, func(sp *servedProfile) bool { return sp.cfg.Approval() }) {
		return webapi.PortalApprovals{}, fmt.Errorf("applications that ask for approval: %w", api.ErrNotFound)
	}
	var out webapi.PortalApprovals
	if out.Coded, err = v.mayAnswer(key, since); err != nil || !out.Coded {
		return out, err
	}
	cfg := c.daemon().cfg
	for _, r := range v.approvals.List(key) {
		a := webapi.PortalApproval{ID: r.ID, Title: r.Profile, ClientIP: r.IP, Requested: r.At.UTC(), Expires: r.Until.UTC()}
		if p := cfg.Profiles[r.Profile]; p != nil && p.Title != "" {
			a.Title = p.Title
		}
		out.Requests = append(out.Requests, a)
	}
	if until, _ := v.approvals.PausedUntil(key); !until.IsZero() {
		until = until.UTC()
		out.PausedUntil = &until
	}
	return out, nil
}

// PortalAnswer implements webapi.Portal: only a request of the account of
// the session is answered.
func (c *controller) PortalAnswer(key, id string, d approve.Decision, since time.Time) error {
	v, _, err := c.portalPerson(key)
	if err != nil {
		return err
	}
	switch ok, err := v.mayAnswer(key, since); {
	case err != nil:
		return err
	case !ok:
		return webapi.ErrCode
	}
	_, err = v.approvals.Decide(id, key, d, approve.ByPortal)
	if errors.Is(err, approve.ErrGone) || errors.Is(err, approve.ErrChannel) {
		return webapi.ErrApprovalGone
	}
	return err
}

// approvalView is a request as an administrator sees it.
func approvalView(r approve.Request) api.Approval {
	return api.Approval{ID: r.ID, Account: r.Account, Profile: r.Profile, ClientIP: r.IP, Requested: r.At.UTC(), Expires: r.Until.UTC()}
}

// Approvals implements api.Approvals and webapi.Panel.
func (c *controller) Approvals() []api.Approval {
	v := c.daemon().state.vault
	if v == nil {
		return nil
	}
	var out []api.Approval
	for _, r := range v.approvals.All() {
		out = append(out, approvalView(r))
	}
	return out
}

// ApprovalCancel implements api.Approvals and webapi.Panel: the sign-in is
// refused. There is no counterpart that approves (SPEC §36.3).
func (c *controller) ApprovalCancel(id string) (api.Approval, error) {
	v := c.daemon().state.vault
	if v == nil {
		return api.Approval{}, api.ErrNoStore
	}
	r, err := v.approvals.Cancel(id)
	if err != nil {
		return api.Approval{}, fmt.Errorf("request to confirm a sign-in: %w", api.ErrNotFound)
	}
	return approvalView(r), nil
}
