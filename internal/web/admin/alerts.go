package admin

// This file: the alerts on the overview and the mark in the menu (SPEC
// §42.2). The role admin sees what the alert is about and where its cause
// is removed; the other roles see its name, since when it lasts and whom
// to tell.

import (
	"cmp"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"aldap/internal/web/core"
)

// alertView is one banner of the overview.
type alertView struct {
	Index int
	Title string
	Text  string
	App   string
	Since string
	// Href leads to the page where the cause is removed, Action names it.
	Href, Action string
}

// alertCause is how the panel shows one cause: the title for every role,
// the page for the role admin with the name of the link.
type alertCause struct{ title, href, action string }

// alertCauses are the causes of the core in this version; a cause the
// panel does not know has a general title.
var alertCauses = map[string]alertCause{
	core.AlertDirectory:   {"overview.alert.directory", "#ds-h", "overview.alert.servers"},
	core.AlertStoreLocked: {"overview.alert.store", "#st-h", "overview.alert.storage"},
	core.AlertBackup:      {"overview.alert.backup", "#bk-h", "overview.alert.copies"},
	core.AlertLockdown:    {"overview.alert.lockdown", pathLocks + "#pm-h", "overview.alert.locks"},
	core.AlertAttack:      {"overview.alert.attack", pathLocks + "#sp-h", "overview.alert.locks"},
	core.AlertHeld:        {"overview.held.title", pathSync, "overview.held.review"},
	core.AlertDisk:        {"overview.alert.disk", "", "overview.alert.settings"},
	core.AlertSeal:        {"overview.alert.seal", pathLogCheck, "overview.alert.seal_open"},
	core.AlertEnded:       {title: "overview.alert.ended"},
	core.AlertBreached:    {"overview.alert.breached", pathSettings + "#bp-h", "overview.alert.breached_open"},
	core.AlertTechnical:   {"overview.alert.technical", pathTechLogins, "overview.alert.technical_open"},
	core.AlertProxy:       {title: "overview.alert.proxy"},
	core.AlertRecords:     {"overview.alert.records", pathUsers, "overview.alert.records_open"},
	core.AlertNames:       {"overview.alert.names", pathGroupList, "overview.alert.names_open"},
	core.AlertTerms:       {title: "overview.alert.term"},
	core.AlertRecipients:  {"overview.alert.recipients", pathRecipients, "overview.alert.recipients_open"},
}

// backupAhead is the reason of the alert about copies named with a time
// after the clock of the server.
const backupAhead = "ahead"

// alertVolumes are the names of the volumes with the key that says how
// much is kept there.
var alertVolumes = map[string]struct{ name, key string }{
	"store":  {"overview.alert.volume.store", "server.disk_free_warn_percent"},
	"backup": {"overview.alert.volume.backup", "store.backup.keep"},
	"events": {"overview.alert.volume.events", "events.file.max_files"},
	"seals":  {"overview.alert.volume.seals", "privacy.seal_dir"},
}

// alertReasons say why the last scheduled copy is missing.
var alertReasons = map[string]string{
	"dir": "overview.alert.backup_dir", "write": "overview.alert.backup_write", "rotate": "overview.alert.backup_rotate",
	"stale": "overview.backup.stale", backupAhead: "overview.backup.ahead",
}

// sealReasons say what is wrong with the log of actions with personal data
// or its seals.
var sealReasons = map[string]string{
	core.SealNotSet: "overview.alert.seal_not_set", core.SealUnavailable: "overview.alert.seal_unavailable", core.SealMismatch: "overview.alert.seal_mismatch",
	core.SealLost: "overview.alert.seal_lost", core.SealUnchecked: "overview.alert.seal_unchecked",
}

// endedReasons say what is wrong with the list of deleted and blocked
// people.
var endedReasons = map[string]string{
	"unavailable": "overview.alert.ended_unavailable", "damaged": "overview.alert.ended_damaged", "missing": "overview.alert.ended_missing",
	"other": "overview.alert.ended_other",
}

// reasonTexts are the texts of the alerts that differ by their reason.
var reasonTexts = map[string]map[string]string{
	core.AlertBackup: alertReasons,
	core.AlertSeal:   sealReasons,
	core.AlertEnded:  endedReasons,
}

// recordReasons say what is wrong with the records of accounts.
var recordReasons = map[string]string{
	"two_directories": "overview.alert.records_two_directories", "no_key": "overview.alert.records_no_key",
	recordsNameHeld: "overview.alert.records_name_held", recordsAdmins: "overview.alert.records_admins_partial",
	recordsCopyLoss: "overview.alert.records_copy_loss",
}

// Reasons of the alert about records with a page of their own.
const (
	recordsNameHeld = "name_held"
	recordsAdmins   = "admins_partial"
	recordsCopyLoss = "copy_loss"
)

// recordCauses are the reasons of the alert about records that have a title and
// a page of their own.
var recordCauses = map[string]alertCause{
	recordsNameHeld: {"overview.alert.records_name_held_title", pathHeld, "overview.alert.records_name_held_open"},
	recordsAdmins:   {"overview.alert.records_admins_partial_title", pathAdmins, "overview.alert.records_admins_partial_open"},
	recordsCopyLoss: {"overview.alert.records_copy_loss_title", pathApps, "overview.alert.records_copy_loss_open"},
}

// nameReasons say what an administrator has to look at in the names of the
// own directory.
var nameReasons = map[string]string{"no_role_group": "overview.alert.names_no_role_group", "look_alike": "overview.alert.names_look_alike"}

// countReasons are the texts of the alerts that say how many accounts or
// names they are about.
var countReasons = map[string]map[string]string{
	core.AlertRecords: recordReasons,
	core.AlertNames:   nameReasons,
}

// termDetail fills the alert about the terms of data requests and data
// breaches: how many are open and when the first term ends.
func (p *overviewPage) termDetail(a core.Alert, v *alertView) {
	var key, date, action string
	switch a.Reason {
	case "requests":
		if t, err := time.ParseInLocation(time.DateOnly, a.Object, p.Now.Location()); err == nil {
			date = p.Catalog().Day(t, p.Now)
		}
		key, action, v.Href = "overview.alert.term_requests", "overview.alert.term_requests_open", pathRequests
	case "breaches":
		if t, err := time.Parse(time.RFC3339, a.Object); err == nil {
			date = p.Catalog().DayTime(t.In(p.Now.Location()), p.Now)
		}
		key, action, v.Href = "overview.alert.term_breaches", "overview.alert.term_breaches_open", pathBreaches
	default:
		return
	}
	v.Text, v.Action = p.T(key, "count", strconv.Itoa(a.Accounts), "date", date), p.T(action)
}

// alertPages name the web application of the alert about a proxy.
var alertPages = map[string]string{"portal": "signins.app.portal", "admin": "signins.app.admin"}

// alertKinds are the texts of the kinds of an attack.
var alertKinds = map[string]string{
	"spray": "overview.alert.spray", "stuffing": "overview.alert.stuffing", "slow_brute": "overview.alert.slow_brute", "enumeration": "overview.alert.enumeration",
}

// alertViews are the banners of the alerts of the session. Of a directory
// that refuses the service account the banner of the refusal tells more.
func (h *Handler) alertViews(r *http.Request, p *overviewPage, ov core.Overview) []alertView {
	var out []alertView
	for _, a := range p.sess.Alerts {
		if p.Refused != nil && a.Cause == core.AlertDirectory && a.Reason == "refused" {
			continue
		}
		cause, known := alertCauses[a.Cause]
		if !known {
			cause = alertCause{title: "overview.alert.unknown"}
		}
		if a.Cause == core.AlertBackup && a.Reason == backupAhead {
			cause.title = "overview.alert.backup_ahead"
		}
		if own, ok := recordCauses[a.Reason]; ok && a.Cause == core.AlertRecords {
			cause = own
		}
		v := alertView{Index: len(out), Title: p.T(cause.title)}
		if !a.Since.IsZero() {
			v.Since = p.T("overview.alert.since", "time", p.Catalog().ClockOrDay(a.Since, p.Now))
		}
		if p.Admin() {
			h.alertDetail(r, p, ov, a, &v)
			if cause.action != "" {
				v.Action = p.T(cause.action)
				if v.Href == "" {
					v.Href = cause.href
				}
			}
		} else {
			v.Text = p.T("overview.alert.tell")
		}
		out = append(out, v)
	}
	return out
}

// heldDetail is alertDetail of an update of the directory that waits.
func (h *Handler) heldDetail(r *http.Request, p *overviewPage, ov core.Overview, a core.Alert, v *alertView) {
	v.Href = pathSync + "?" + url.Values{"app": {a.Object}}.Encode()
	if len(ov.Replicas) > 1 {
		v.App = p.T("overview.held.app", "app", a.Object)
	}
	held, err := h.core.AdminHeld(r.Context(), p.who, a.Object)
	if err != nil {
		h.log.Warn("held update not read", "app", a.Object, "err", err)
		return
	}
	v.Text = p.T("overview.held.text", "lost", held.Lost, "before", held.Before,
		"percent", int(math.Round(held.Percent)), "limit", ov.GuardPercent)
}

// alertDetail fills what the role admin sees besides.
func (h *Handler) alertDetail(r *http.Request, p *overviewPage, ov core.Overview, a core.Alert, v *alertView) {
	switch a.Cause {
	case core.AlertDirectory:
		v.Text = p.T("overview.alert.directory_text", "directory", a.Object)
	case core.AlertStoreLocked:
		v.Text = p.T("overview.store.locked_note")
	case core.AlertBackup, core.AlertSeal, core.AlertEnded:
		if key := reasonTexts[a.Cause][a.Reason]; key != "" {
			v.Text = p.T(key, "log", p.logName(a.Object))
		}
	case core.AlertRecords, core.AlertNames:
		if key := countReasons[a.Cause][a.Reason]; key != "" {
			v.Text = p.T(key, "app", a.Object, "directory", a.Object, "group", a.Object, "names", cmp.Or(strings.Join(a.Names, ", "), a.Object), "count", strconv.Itoa(a.Accounts))
		}
	case core.AlertTerms:
		p.termDetail(a, v)
	case core.AlertRecipients:
		v.Text = p.T("overview.alert.recipients_text", "count", strconv.Itoa(a.Accounts), "names", strings.Join(a.Names, ", "))
	case core.AlertBreached:
		v.Text = p.T("overview.alert.breached_text")
	case core.AlertTechnical:
		v.Text = p.T("overview.alert.technical_text", "app", a.Object, "address", a.Address, "failures", p.N("count.wrong_passwords", a.Failures))
	case core.AlertProxy:
		if page := alertPages[a.Object]; page != "" {
			v.Text = p.T("overview.alert.proxy_text", "page", p.T(page), "address", a.Address)
		}
	case core.AlertLockdown:
		v.Text = p.T("locks.mode.on_text")
	case core.AlertAttack:
		if key := alertKinds[a.Object]; key != "" {
			v.Text = p.T(key, "accounts", p.N("count.accounts", a.Accounts), "addresses", p.N("count.addresses", a.Addresses))
		}
	case core.AlertHeld:
		h.heldDetail(r, p, ov, a, v)
	case core.AlertDisk:
		if vol := alertVolumes[a.Object]; vol.name != "" && a.FreePercent != nil {
			v.Href = editHref(vol.key)
			v.Text = p.T("overview.alert.disk_text", "volume", p.T(vol.name), "percent", *a.FreePercent)
		}
	}
}
