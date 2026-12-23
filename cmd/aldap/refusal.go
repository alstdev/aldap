package main

import (
	"fmt"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
)

// checkGap is how soon a check on request («Check now») of the same
// directory runs again: a double press or a second administrator does
// not bind the service account twice, which counts towards a lockout of
// the account in the directory when its password is still wrong.
const checkGap = 10 * time.Second

// errServiceRefused answers the console in proxy mode while the directory
// refuses the service account (SPEC §32.4): the password is checked in
// that directory, so the answer is the common refusal for every name.
// In vault and standalone mode the console answers api.ErrServiceRefused
// after a right console password and code, and the user page answers it
// to every name.
var errServiceRefused = fmt.Errorf("%w: the directory refuses the service account of Insigno", api.ErrUnavailable)

// globalUseCopy reports [directory] on_service_refusal = "use_copy" in
// server.mode = vault: the user page and the console keep working from
// the copy while the directory refuses the service account.
func (d *daemon) globalUseCopy() bool {
	return d.cfg.Server.Mode == "vault" && d.cfg.Directory.OnServiceRefusal == config.OnServiceRefusalUseCopy
}

// adminRefused reports whether the administrators of the directory are
// refused the console: the directory refuses the service account of the
// upstream of [web.admin], and the copy is not allowed. The emergency
// administrator signs in all the same.
func (d *daemon) adminRefused() bool {
	up := d.upstreams[d.cfg.Web.Admin.UpstreamName(d.cfg)]
	return up != nil && up.Refused() && !d.globalUseCopy()
}

// portalRefused reports whether the user page refuses every sign-in: the
// directory refuses the service account of the upstream of a profile with
// own passwords, and the copy is not allowed. Everyone gets the same
// answer, so it does not tell whose account is behind that upstream.
func (d *daemon) portalRefused() bool {
	if d.globalUseCopy() {
		return false
	}
	for _, sp := range d.profiles {
		if sp.cfg.Auth != authLocal {
			continue
		}
		if up := d.upstreams[sp.cfg.Upstream]; up != nil && up.Refused() {
			return true
		}
	}
	return false
}

// CheckUpstream implements api.UpstreamChecker: the service account of
// the upstream binds again and every server is checked at once (SPEC
// §32.4, «Check now»). A second request within checkGap does nothing.
func (c *controller) CheckUpstream(name string) error {
	d := c.daemon()
	u := d.upstreams[name]
	if u == nil {
		return fmt.Errorf("upstream %q: %w", name, api.ErrNotFound)
	}
	now := time.Now()
	if v, ok := d.state.checked.Load(name); ok {
		if last, ok := v.(time.Time); ok && now.Sub(last) < checkGap {
			return nil
		}
	}
	d.state.checked.Store(name, now)
	u.Resume()
	d.log.Info("directory servers checked on request", "upstream", name)
	return nil
}

// CheckUpstreams checks every upstream at once (the console, «Check
// now»).
func (c *controller) CheckUpstreams() error {
	for _, name := range sortedKeys(c.daemon().upstreams) {
		if err := c.CheckUpstream(name); err != nil {
			return err
		}
	}
	return nil
}
