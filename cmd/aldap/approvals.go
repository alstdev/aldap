package main

// This file: the requests of people to confirm their own sign-ins (SPEC
// §36.1–§36.3) for the applications, the user page, the console and the
// API. The queue lives in memory (internal/approve).

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/api"
	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/ratelimit"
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
	v := d.state.vault
	return &vdir.ApprovalOptions{Queue: v.approvals, Channels: d.answerChannels(p), Timeout: d.cfg.ApproveTimeoutOf(p), Ahead: p.Ahead(),
		Connected: func(key string) (time.Time, error) {
			t, _, err := v.twofa.TOTPOf(key)
			return t.Enrolled, err
		}}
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
	out := webapi.PortalApprovals{Asks: slices.ContainsFunc(u.profiles, func(sp *servedProfile) bool { return sp.cfg.Approval() && !sp.cfg.Ahead() })}
	if out.Coded, err = v.mayAnswer(key, since); err != nil {
		return webapi.PortalApprovals{}, err
	}
	d := c.daemon()
	open := map[string]time.Time{}
	if out.Coded {
		for _, w := range v.approvals.Windows(key) {
			open[w.Profile] = w.Until.UTC()
		}
	}
	for _, sp := range u.profiles {
		if !sp.cfg.Ahead() {
			continue
		}
		w := webapi.PortalWindow{App: sp.name, Title: d.titleOf(sp.name), OpenForS: int64(sp.cfg.ApproveAhead.D() / time.Second)}
		if until, ok := open[sp.name]; ok {
			w.OpenUntil = &until
		}
		if out.Coded {
			channels, err := d.answerChannels(sp.cfg)(key)
			if err != nil {
				return webapi.PortalApprovals{}, vaultAPIError(err)
			}
			w.Elsewhere, w.Systems = elsewhere(channels)
		}
		out.Windows = append(out.Windows, w)
	}
	slices.SortFunc(out.Windows, func(a, b webapi.PortalWindow) int {
		return cmp.Or(cmp.Compare(a.Title, b.Title), cmp.Compare(a.App, b.App))
	})
	if !out.Coded {
		return out, nil
	}
	for _, r := range v.approvals.List(key) {
		a := webapi.PortalApproval{ID: r.ID, Title: d.titleOf(r.Profile), ClientIP: r.IP, Requested: r.At.UTC(), Expires: r.Until.UTC()}
		// Only where the application still takes answers: approve_by may
		// have changed since the request was made.
		a.Elsewhere, a.Systems = elsewhere(slices.DeleteFunc(slices.Clone(r.By), func(ch string) bool { return !d.takesAnswer(r.Profile, ch) }))
		out.Requests = append(out.Requests, a)
	}
	for _, e := range v.approvals.Entries(key) {
		out.SignIns = append(out.SignIns, webapi.PortalSignIn{ID: e.ID, Title: d.titleOf(e.Profile), ClientIP: e.IP, At: e.At.UTC(), Count: e.Count, Refused: e.Refused})
	}
	if until, _ := v.approvals.PausedUntil(key); !until.IsZero() {
		until = until.UTC()
		out.PausedUntil = &until
	}
	return out, nil
}

// elsewhere tells whether the channels leave out the user page, and names
// the systems among them then.
func elsewhere(channels []string) (bool, []string) {
	if slices.Contains(channels, config.ChannelPortal) {
		return false, nil
	}
	var systems []string
	for _, ch := range channels {
		if name, ok := strings.CutPrefix(ch, config.ChannelAPI); ok {
			systems = append(systems, name)
		}
	}
	return true, systems
}

// mayAct refuses a session of the person that may not answer (mayAnswer).
func (c *controller) mayAct(key string, since time.Time) (*vaultState, *portalUser, error) {
	v, u, err := c.portalPerson(key)
	if err != nil {
		return nil, nil, err
	}
	switch ok, err := v.mayAnswer(key, since); {
	case err != nil:
		return nil, nil, err
	case !ok:
		return nil, nil, webapi.ErrCode
	}
	return v, u, nil
}

// PortalAnswer implements webapi.Portal: only a request of the account of
// the session is answered, and confirmed only while the application takes
// answers from the page; a refusal is always taken.
func (c *controller) PortalAnswer(key, id string, d approve.Decision, since time.Time) error {
	v, _, err := c.mayAct(key, since)
	if err != nil {
		return err
	}
	if r, err := v.approvals.Get(id); d == approve.Approved && (err != nil || !c.daemon().takesAnswer(r.Profile, config.ChannelPortal)) {
		return webapi.ErrApprovalGone
	}
	_, err = v.approvals.Decide(id, key, d, approve.ByPortal)
	if errors.Is(err, approve.ErrGone) || errors.Is(err, approve.ErrChannel) {
		return webapi.ErrApprovalGone
	}
	return err
}

// PortalWindow implements webapi.Portal: sign-in is opened to an
// application of the person that takes it ahead (SPEC §36.5), and closed
// whatever the application takes now. An application that takes no answers
// from the page opens nothing here.
func (c *controller) PortalWindow(key, app string, open bool, since time.Time) error {
	v, u, err := c.mayAct(key, since)
	if err != nil {
		return err
	}
	if !open {
		if err := v.approvals.CloseWindow(key, app); err != nil {
			return webapi.ErrApprovalGone
		}
		return nil
	}
	i := slices.IndexFunc(u.profiles, func(sp *servedProfile) bool {
		return sp.name == app && sp.cfg.Ahead() && sp.cfg.TakesAnswer(config.ChannelPortal)
	})
	if i < 0 {
		return fmt.Errorf("sign-in opened ahead in application %q: %w", app, api.ErrNotFound)
	}
	_, err = v.approvals.OpenWindow(key, u.acct.Name(), app, approve.ByPortal, u.profiles[i].cfg.ApproveAhead.D())
	if errors.Is(err, approve.ErrPaused) {
		return webapi.ErrApprovalsPaused
	}
	return err
}

// PortalDisown implements webapi.Portal: «This was not me» about a listed
// sign-in counts as a failed sign-in of its address, as one about a request
// (SPEC §36.2, §36.5).
func (c *controller) PortalDisown(key, id string, since time.Time) error {
	v, _, err := c.mayAct(key, since)
	if err != nil {
		return err
	}
	e, err := v.approvals.Disown(id, key, approve.ByPortal)
	if err != nil {
		return webapi.ErrApprovalGone
	}
	d := c.daemon()
	p := d.cfg.Profiles[e.Profile]
	if p == nil {
		return nil // the application is gone, and its limits with it
	}
	guard, err := d.state.limiter.Policy(e.Profile, d.cfg.Ratelimit.With(p.Ratelimit))
	if err != nil {
		return fmt.Errorf("profile.%s: %w", e.Profile, err)
	}
	// The name a bind of the account is counted under (vdir): the address
	// counts different accounts, and this is not another one.
	guard.Record(ratelimit.Outcome{IP: e.IP, Account: ratelimit.AccountKey(e.Account), Reason: ratelimit.ReasonNotMe, Released: true})
	return nil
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
