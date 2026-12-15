package main

import (
	"fmt"

	"aldap/internal/api"
	"aldap/internal/config"
)

// errServiceRefused answers the console and the user page while the
// directory refuses the service account (SPEC §32.4).
var errServiceRefused = fmt.Errorf("%w: the directory refuses the service account of ALDAP", api.ErrUnavailable)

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
