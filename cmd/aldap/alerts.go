package main

// This file: the alerts (SPEC §42.2), the states in which the server
// cannot work as it should or is under attack. An alert is read from the
// state of the server each time and ends with its cause.

import (
	"sort"
	"time"

	"aldap/internal/api"
	"aldap/internal/upstream"
)

// alertCauses find the alerts of each cause; a new cause is added here
// and to api.AlertCauses.
var alertCauses = map[string]func(*daemon) []api.Alert{
	api.AlertDirectory:   (*daemon).directoryAlerts,
	api.AlertStoreLocked: (*daemon).storeAlerts,
	api.AlertBackup:      (*daemon).backupAlerts,
	api.AlertLockdown:    (*daemon).lockdownAlerts,
	api.AlertAttack:      (*daemon).attackAlerts,
	api.AlertHeld:        (*daemon).heldAlerts,
	api.AlertDisk:        (*daemon).diskAlerts,
	api.AlertSeal:        (*daemon).sealAlerts,
	api.AlertEnded:       (*daemon).endedAlerts,
	api.AlertBreached:    (*daemon).breachedAlerts,
	api.AlertTechnical:   (*daemon).technicalAlerts,
	api.AlertProxy:       (*daemon).proxyAlerts,
	api.AlertRecords:     (*daemon).recordAlerts,
	api.AlertNames:       (*daemon).nameAlerts,
	api.AlertTerms:       (*daemon).termAlerts,
	api.AlertRecipients:  (*daemon).recipientAlerts,
}

// alerts lists the alerts that hold now, in the order of their causes.
func (d *daemon) alerts() []api.Alert {
	out := []api.Alert{}
	for _, cause := range api.AlertCauses {
		for _, a := range alertCauses[cause](d) {
			a.Cause, a.Since = cause, a.Since.UTC()
			out = append(out, a)
		}
	}
	return out
}

// Alerts implements api.Backend and webapi.Panel.
func (c *controller) Alerts() []api.Alert { return c.daemon().alerts() }

// directoryAlerts are the directories without a server that can be used:
// every server is down, or refuses the service account.
func (d *daemon) directoryAlerts() []api.Alert {
	var out []api.Alert
	for _, name := range sortedKeys(d.upstreams) {
		up := d.upstreams[name]
		servers := up.Status()
		var last time.Time
		unusable := len(servers) > 0
		for _, s := range servers {
			if s.State != upstream.StateDown && s.State != upstream.StateRefused {
				unusable = false
			}
			if s.LastChange.After(last) {
				last = s.LastChange
			}
		}
		a := api.Alert{Object: name, Since: last}
		if up.Refused() {
			a.Reason = "refused"
		}
		if unusable || a.Reason != "" {
			out = append(out, a)
		}
	}
	return out
}

func (d *daemon) storeAlerts() []api.Alert {
	v := d.state.vault
	if v == nil || !v.Locked() {
		return nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return []api.Alert{{Since: v.lockedAt, Reason: v.reason}}
}

// backupAlerts tells that the last scheduled copy of the store failed or
// that the copies are late.
func (d *daemon) backupAlerts() []api.Alert {
	v := d.state.vault
	if v == nil || v.bk == nil {
		return nil
	}
	b := v.bk
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.failed != "":
		return []api.Alert{{Since: b.failedAt, Reason: b.failed}}
	case b.staleLocked():
		return []api.Alert{{Since: b.staleAt(), Reason: api.BackupStale}}
	case b.ahead > 0:
		return []api.Alert{{Since: b.aheadAt, Reason: api.BackupAhead}}
	}
	return nil
}

func (d *daemon) lockdownAlerts() []api.Alert {
	if on, _ := d.state.limiter.Lockdown(); !on {
		return nil
	}
	return []api.Alert{{Since: d.state.limiter.LockdownSince()}}
}

func (d *daemon) attackAlerts() []api.Alert {
	attacks := d.state.ids.Attacks()
	out := make([]api.Alert, 0, len(attacks))
	for _, a := range attacks {
		out = append(out, api.Alert{Since: a.FirstSeen, Object: a.Kind, Accounts: a.Accounts, Addresses: len(a.IPs)})
	}
	return out
}

// heldAlerts are the snapshots of the directory that wait for a decision.
func (d *daemon) heldAlerts() []api.Alert {
	var out []api.Alert
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		if h, ok := sp.cache.replica.HeldSnapshot(); ok {
			out = append(out, api.Alert{Since: h.Since, Object: sp.name})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Object < out[j].Object })
	return out
}

// proxyAlerts are the web containers that name a reverse proxy as the
// browser of their people.
func (d *daemon) proxyAlerts() []api.Alert {
	w := d.state.web.Load()
	if w == nil {
		return nil
	}
	var out []api.Alert
	for _, p := range w.ProxyAddresses() {
		out = append(out, api.Alert{Since: p.Since, Object: p.App, Address: p.Address})
	}
	return out
}

// WebContainers implements api.Backend.
func (c *controller) WebContainers() []api.WebContainer { return c.daemon().webContainers() }

// webContainers are the web containers that called; none without [web].
func (d *daemon) webContainers() []api.WebContainer {
	w := d.state.web.Load()
	if w == nil {
		return nil
	}
	return w.WebContainers()
}

func (d *daemon) diskAlerts() []api.Alert { return d.state.disks.alerts() }
