package admin

import (
	"math"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// overviewEvents is how many of the latest events the overview shows.
const overviewEvents = 10

// keyView is a note about the record keys of a directory.
type keyView struct {
	Index int
	Title string
	Text  string
}

type serverView struct {
	Host  string
	State ui.Chip
	// Since says since when the state holds; KX names the key exchange
	// of the last TLS handshake with the server.
	Since string
	KX    string
}

// egressView is one web container of the card about outgoing connections.
type egressView struct {
	Page, Name string
	State      ui.Chip
	Note       string
}

type copyView struct {
	// Count is empty when there is no copy; Empty then says why.
	Count   string
	Updated string
	Note    string
	Empty   string
}

type storeView struct {
	State     ui.Chip
	Passwords string
	Note      string
	// Retry offers to ask for the second key half once more: the store
	// is locked and the role is admin (SPEC §33.3).
	Retry bool
}

type appView struct {
	Name       string
	Port       string
	Passwords  string
	Second     string
	SecondOn   bool
	Transition string
	NoPassword string
	Logins     string
}

type eventView struct {
	ISO     string
	Time    string
	Text    string
	Class   string
	Account string
	Address string
}

// overviewPage is the data of the first page of the panel (SPEC §21.3).
type overviewPage struct {
	*panelPage
	Loaded bool
	// Alerts are the states of SPEC §42.2.
	Alerts []alertView
	Keys   []keyView
	// Versions names the versions of the service and the panel when they
	// differ (SPEC §21.3).
	Versions string
	// Experimental shows the line about Windows; nothing closes it (SPEC
	// §42.10).
	Experimental bool
	// Breached warns that a list of breached passwords by link is out of
	// date (SPEC §31.8).
	Breached string
	// Refused is the banner while a directory refuses the service
	// account; Check offers «Check now» in the card of the servers.
	Refused *refusedView
	Check   bool
	Servers []serverView
	Copy    copyView
	Backup  *backupView
	KX      *kxView
	Egress  []egressView
	Store   storeView
	// ShowStore is false in proxy mode without a storage: there is
	// nothing to say about it.
	ShowStore bool
	Blocks    string
	Locks     string
	// People is the tile of the roles below admin with the number of
	// accounts; Passwords says how many have an own password.
	People, Passwords string
	// Age counts the passwords whose age ends soon or ended; nil without
	// a limit. Marks counts the passwords that must be changed and those
	// found in the list of breached passwords; nil while there are none
	// (SPEC §31.9).
	Age   *ageView
	Marks *marksView
	// Inactive is the tile of the lock for inactivity.
	Inactive *inactiveTileView
	// Closed says how many recipients get no data of people; empty while
	// all do (SPEC §47.5).
	Closed string
	Apps   []appView
	Events []eventView
	Weaker []weakerView
	// Twice are the keys set in two places that the panel decides.
	Twice []string
}

func (h *Handler) overview(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "overview.title")
	if !ok {
		return
	}
	ov, err := h.core.AdminOverview(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	base.Mode = ov.Mode
	p := overviewPage{panelPage: base, Loaded: true}
	cat := p.Catalog()
	p.Blocks = p.Num(ov.Blocks)
	p.Age = ageTile(base, ov.PasswordAge)
	p.Marks = marksTile(base, ov.PasswordMarks)
	p.Inactive = inactiveTile(base, ov.Inactivity)
	p.Locks = p.T("overview.blocks.locks", "accounts", p.N("count.accounts", ov.LockAccounts), "addresses", p.N("count.addresses", ov.LockAddresses))
	if !p.Admin() {
		// The state of the server is for the role admin (SPEC §42.1).
		p.Alerts = h.alertViews(r, &p, ov)
		p.People = cat.N("overview.copy.users", ov.Users)
		if ov.WithPassword != nil && p.Vault() {
			p.Passwords = cat.N("overview.store.passwords", ov.Users, "with", *ov.WithPassword)
		}
		h.render.Render(w, http.StatusOK, "overview", p)
		return
	}
	p.Experimental, p.Closed = ov.Experimental, recipientsTile(base)
	if base.otherVersion {
		unknown := p.T("overview.versions.unknown")
		p.Versions = p.T("overview.versions.text", "core", orText(base.Version, unknown), "web", orText(h.version, unknown))
	}

	for _, k := range ov.Keys {
		if v, ok := keyNote(p.Page, k); ok {
			v.Index = len(p.Keys)
			p.Keys = append(p.Keys, v)
		}
	}

	p.Breached = breachedBanner(cat, ov.Breached)
	p.Refused = refusedOf(cat, ov)
	p.Alerts = h.alertViews(r, &p, ov)
	p.Servers, p.Check = serversOf(cat, ov, p.Now)
	// «Check now» is in the banner while a directory refuses the service
	// account; only the role admin may ask (SPEC §32.4).
	p.Check = p.Check && p.Refused == nil && p.Admin()

	p.Copy = copyOf(cat, ov)
	if p.Copy.Count != "" && p.Refused != nil && !ov.CopyOnRefusal {
		p.Copy.Note = cat.T("overview.copy.refused")
	}
	p.Backup, p.KX, p.Weaker = backupOf(cat, ov.Store.Backup, p.Now), kxOf(cat, ov.KeyExchange), weakerOf(cat, ov)
	p.Twice = ov.Twice
	p.Egress = egressOf(cat, ov.WebContainers)
	p.Store, p.ShowStore = storeOf(cat, ov), p.Vault() || ov.Store.Configured
	p.Store.Retry = ov.Store.State == "locked" && p.Admin()

	for _, a := range ov.Apps {
		p.Apps = append(p.Apps, appOf(cat, a, p.Now))
	}
	for i := len(ov.Events) - 1; i >= 0 && len(p.Events) < overviewEvents; i-- {
		p.Events = append(p.Events, eventOf(cat, ov.Events[i], p.Now))
	}
	h.render.Render(w, http.StatusOK, "overview", p)
}

// keyNote renders a note about the record keys of a directory; a state
// the panel does not know is not shown.
func keyNote(p *ui.Page, k core.KeyNote) (keyView, bool) {
	switch k.State {
	case "moving":
		return keyView{Title: p.T("overview.keys.moving.title"), Text: p.T("overview.keys.moving.text", "upstream", k.Upstream)}, true
	case "held":
		return keyView{Title: p.T("overview.keys.held.title"),
			Text: p.T("overview.keys.held.text", "upstream", k.Upstream, "count", p.Num(k.Count), "total", p.Num(k.Total), "attribute", k.Attribute)}, true
	case "left":
		return keyView{Title: p.T("overview.keys.left.title"), Text: p.N("overview.keys.left.text", k.Count, "upstream", k.Upstream)}, true
	case "no_key":
		return keyView{Title: p.T("overview.keys.nokey.title"), Text: p.N("overview.keys.nokey.text", k.Count, "upstream", k.Upstream, "attribute", k.Attribute)}, true
	}
	return keyView{}, false
}

// serverHost is the host of a directory server address.
func serverHost(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return raw
	}
	return u.Hostname()
}

func serverChip(cat *ui.Catalog, s core.UpstreamServer, now time.Time) ui.Chip {
	switch s.State {
	case "up":
		if s.LatencyMS != nil {
			return ui.Chip{Kind: "ok", Text: cat.T("overview.servers.up_ms", "ms", int(math.Ceil(*s.LatencyMS)))}
		}
		return ui.Chip{Kind: "ok", Text: cat.T("overview.servers.up")}
	case "down":
		if s.Since != nil {
			return ui.Chip{Kind: "warn", Text: cat.T("overview.servers.down_since", "time", cat.ClockOrDay(*s.Since, now))}
		}
		return ui.Chip{Kind: "warn", Text: cat.T("overview.servers.down")}
	case "refused":
		return ui.Chip{Kind: "bad", Text: cat.T("overview.servers.refused")}
	}
	return ui.Chip{Text: cat.T("overview.servers.unknown")}
}

func copyOf(cat *ui.Catalog, ov core.Overview) copyView {
	if len(ov.Replicas) == 0 {
		return copyView{Empty: cat.T("overview.copy.unused")}
	}
	var age int64 = -1
	for _, rep := range ov.Replicas {
		if rep.Synced && rep.AgeS > age {
			age = rep.AgeS
		}
	}
	if age < 0 {
		return copyView{Empty: cat.T("overview.copy.none")}
	}
	return copyView{
		Count:   cat.N("overview.copy.users", ov.Users),
		Updated: cat.T("overview.copy.updated", "ago", cat.Ago(time.Duration(age)*time.Second)),
		Note:    cat.T("overview.copy.note"),
	}
}

func storeOf(cat *ui.Catalog, ov core.Overview) storeView {
	switch ov.Store.State {
	case "unlocked":
		v := storeView{State: ui.Chip{Kind: "ok", Text: cat.T("overview.store.open")}}
		if ov.WithPassword != nil && core.OwnPasswords(ov.Mode) {
			v.Passwords = cat.N("overview.store.passwords", ov.Users, "with", *ov.WithPassword)
		}
		switch ov.Store.Half2 {
		case "keyholder":
			v.Note = cat.T("overview.store.key_keyholder")
		case "file":
			v.Note = cat.T("overview.store.key_file")
		}
		return v
	case "locked":
		return storeView{State: ui.Chip{Kind: "bad", Text: cat.T("overview.store.locked")}, Note: cat.T("overview.store.locked_note")}
	}
	return storeView{State: ui.Chip{Text: cat.T("overview.store.none")}}
}

// secondFactors are the texts of second_factor of an application that asks
// for more than the password.
var secondFactors = map[string]string{"totp": "overview.apps.on", "approve": "overview.apps.approve", "totp_or_approve": "overview.apps.either"}

func appOf(cat *ui.Catalog, a core.App, now time.Time) appView {
	v := appView{Name: a.Name, Port: ports(a.Listen), Passwords: cat.T("overview.apps.directory"), Second: cat.T("overview.apps.off"),
		Transition: "—", NoPassword: "—", Logins: cat.Num(a.LoginsToday)}
	if a.Auth == "local" {
		v.Passwords = cat.T("overview.apps.stored")
	}
	if key := secondFactors[a.SecondFactor]; key != "" {
		v.Second, v.SecondOn = cat.T(key), true
	}
	if t := a.Transition; t != nil && t.Until != nil {
		v.Transition = cat.T("overview.apps.ended")
		if t.Active {
			v.Transition = cat.T("overview.apps.until", "date", cat.Day(*t.Until, now))
		}
	}
	if a.NoPassword != nil {
		v.NoPassword = cat.Num(*a.NoPassword)
	}
	return v
}

// ports lists the ports of listen addresses: "6636" or "6636, 6637".
func ports(listen []string) string {
	var out []string
	seen := map[string]bool{}
	for _, l := range listen {
		_, port, err := net.SplitHostPort(l)
		if err != nil {
			port = l
		}
		if port != "" && !seen[port] {
			seen[port] = true
			out = append(out, port)
		}
	}
	if len(out) == 0 {
		return "—"
	}
	return strings.Join(out, ", ")
}

// eventKeys are the texts of the event types.
var eventKeys = map[string]string{ //nolint:gosec // G101: catalog keys of the event texts, no credentials
	"bind_ok": "event.bind_ok", "bind_fail": "event.bind_fail", "bind_blocked": "event.bind_blocked",
	"lock": "event.lock", "unlock": "event.unlock",
	"attack_start": "event.attack_start", "attack_summary": "event.attack_summary", "attack_end": "event.attack_end",
	"recon": "event.recon", "anomaly": "event.anomaly", "honeytoken": "event.honeytoken", "search": "event.search",
	"op_denied": "event.op_denied", "admin_denied": "event.admin_denied", "session_summary": "event.session_summary", "rate_limited": "event.rate_limited",
	"tarpit": "event.tarpit", "lockdown": "event.lockdown",
	"upstream_down": "event.upstream_down", "upstream_up": "event.upstream_up", "upstream_service_bind_suspended": "event.upstream_service_bind_suspended", "stale_served": "event.stale_served",
	"replica_sync_failed": "event.replica_sync_failed", "replica_synced": "event.replica_synced",
	"cert_expiring": "event.cert_expiring", "cert_renewed": "event.cert_renewed",
	"config_reload": "event.config_reload", "insecure_config": "event.insecure_config", "shadow_diff": "event.shadow_diff",
	"api_call": "event.api_call", "api_denied": "event.api_denied", "startup": "event.startup", "shutdown": "event.shutdown",
	"store_locked": "event.store_locked", "store_unlocked": "event.store_unlocked",
	"local_block_set": "event.local_block_set", "local_block_removed": "event.local_block_removed",
	"sync_held": "event.sync_held", "sync_approved": "event.sync_approved", "sync_rejected": "event.sync_rejected",
	"sync_expiry_warning": "event.sync_expiry_warning", "store_keys_migrated": "event.store_keys_migrated",
	"store_backup_done": "event.store_backup_done", "store_backup_failed": "event.store_backup_failed",
	"store_backup_downloaded": "event.store_backup_downloaded",
	"privacy_seal_failed":     "event.privacy_seal_failed", "privacy_log_mismatch": "event.privacy_log_mismatch",
	"log_mismatch": "event.log_mismatch", "log_records_lost": "event.log_records_lost", "log_unchecked": "event.log_unchecked",
	"ended_access_repeated": "event.ended_access_repeated", "ended_access_failed": "event.ended_access_failed",
	"disk_low": "event.disk_low", "disk_ok": "event.disk_ok",
	"breached_list_updated": "event.breached_list_updated", "breached_list_failed": "event.breached_list_failed", "breached_list_missing": "event.breached_list_missing",
	"technical_login_failed":   "event.technical_login_failed",
	"breached_passwords_found": "event.breached_passwords_found", "password_breached": "event.password_breached",
	"password_must_change": "event.password_must_change",
	"password_set":         "event.password_set", "password_changed": "event.password_changed", "password_removed": "event.password_removed", "password_captured": "event.password_captured",
	"password_link_created": "event.password_link_created", "password_link_used": "event.password_link_used",
	"password_link_revoked": "event.password_link_revoked",
	"totp_enrolled":         "event.totp_enrolled", "totp_reset": "event.totp_reset", "self_enrolled": "event.self_enrolled",
	"totp_self_enrolled": "event.totp_self_enrolled",
	"totp_merged":        "event.totp_merged", "console_password_set": "event.console_password_set",
	"console_password_removed": "event.console_password_removed",
	"app_password_set":         "event.app_password_set", "app_password_revoked": "event.app_password_revoked",
	"web_login_ok": "event.web_login_ok", "web_login_fail": "event.web_login_fail", "web_blocked": "event.web_blocked",
	"web_session_ended": "event.web_session_ended", "browser_learned": "event.browser_learned", "browser_removed": "event.browser_removed",
	"approval_requested": "event.approval_requested", "approval_decided": "event.approval_decided", "approval_paused": "event.approval_paused",
	"approval_refused": "event.approval_refused", "system_connected": "event.system_connected", "system_disconnected": "event.system_disconnected",
	"approval_window_opened": "event.approval_window_opened", "approval_window_used": "event.approval_window_used", "approval_window_closed": "event.approval_window_closed",
	"server_request": "event.server_request", "config_changed": "event.config_changed",
	"recipient_blocked": "event.recipient_blocked", "recipient_changed": "event.recipient_changed",
	"admin_action": "event.admin_action", "settings_changed": "event.settings_changed",
	"dir_changed": "event.dir_changed", "dir_import": "event.dir_import",
	"notice_published": "event.notice_published", "notice_acknowledged": "event.notice_acknowledged",
	"data_request_created": "event.data_request_created", "data_request_reminder": "event.data_request_reminder",
	"data_request_closed": "event.data_request_closed", "data_copy_prepared": "event.data_copy_prepared",
	"data_copy_downloaded": "event.data_copy_downloaded", "data_deleted": "event.data_deleted",
	"data_anonymised": "event.data_anonymised", "deletion_postponed": "event.deletion_postponed",
	"deletion_held": "event.deletion_held", "deletion_planned": "event.deletion_planned",
	"breach_created": "event.breach_created", "breach_updated": "event.breach_updated",
	"breach_closed": "event.breach_closed", "breach_reminder": "event.breach_reminder",
	"account_inactive_locked": "event.account_inactive_locked", "app_access_inactive": "event.app_access_inactive",
	"account_inactive_restored": "event.account_inactive_restored", "app_access_restored": "event.app_access_restored",
}

// serversOf lists the directory servers; down is true when one of them
// is not up.
func serversOf(cat *ui.Catalog, ov core.Overview, now time.Time) (out []serverView, down bool) {
	for _, up := range ov.Upstreams {
		stopped := suspended(up)
		for _, s := range up.Servers {
			out = append(out, serverOf(cat, s, stopped, now))
			if s.State != "up" {
				down = true
			}
		}
	}
	return out, down
}

// appLinkKeys are the texts of the events of a link for connecting the
// authenticator app; the same events of a password link have their own.
var appLinkKeys = map[string]string{ //nolint:gosec // G101: catalog keys of the event texts, no credentials
	"password_link_created": "event.app_link_created", "password_link_used": "event.app_link_used",
	"password_link_revoked": "event.app_link_revoked",
}

// appLinkText describes an event of a link for connecting the app; ""
// for any other event.
func appLinkText(cat *ui.Catalog, e core.Event) string {
	key, ok := appLinkKeys[e.Event]
	if !ok || e.Data["purpose"] != core.LinkTOTP {
		return ""
	}
	return cat.T(key)
}

// eventText describes an event in the language of the page. A type the
// panel does not know is shown by its name.
func eventText(cat *ui.Catalog, e core.Event) string {
	if text := appLinkText(cat, e); text != "" {
		return text
	}
	if f, ok := eventTexts[e.Event]; ok {
		if text := f(cat, e); text != "" {
			return text
		}
	}
	if key, ok := eventKeys[e.Event]; ok {
		return cat.T(key)
	}
	return e.Event
}

// eventTexts are the descriptions that depend on the data of an event;
// an empty result falls back to the plain text of the type.
var eventTexts = map[string]func(*ui.Catalog, core.Event) string{
	"lock": func(cat *ui.Catalog, e core.Event) string {
		if e.Failures != nil && *e.Failures > 0 {
			return cat.N("event.lock_failures", *e.Failures)
		}
		return ""
	},
	"upstream_down":                   upstreamDownText,
	"upstream_service_bind_suspended": suspendedText,
	"web_login_fail":                  refusedLoginText,
	"bind_fail":                       refusedLoginText,
	"bind_blocked":                    blockedLoginText,
	"store_backup_done": func(cat *ui.Catalog, e core.Event) string {
		if keep, ok := e.Data["keep"].(float64); ok && keep >= 1 {
			return cat.N("event.store_backup_kept", int(keep))
		}
		return ""
	},
	"ended_access_repeated": func(cat *ui.Catalog, e core.Event) string {
		n := map[string]int{}
		for _, k := range []string{"deleted", "disabled", "expired", "blocked"} {
			v, _ := e.Data[k].(float64) //nolint:errcheck // 0 for another type
			n[k] = int(v)
		}
		return cat.T("event.ended_access_repeated_text", "deleted", n["deleted"], "disabled", n["disabled"], "expired", n["expired"], "blocked", n["blocked"])
	},
	"ended_access_failed": func(cat *ui.Catalog, e core.Event) string {
		reason, _ := e.Data["reason"].(string) //nolint:errcheck // "" for another type
		if key := endedReasons[reason]; key != "" {
			return cat.T(key)
		}
		return ""
	},
	"store_backup_downloaded": func(cat *ui.Catalog, e core.Event) string {
		by, _ := e.Data["by"].(string) //nolint:errcheck // "" for another type
		if by == "" {
			return ""
		}
		if whole, ok := e.Data["complete"].(bool); ok && !whole {
			return cat.T("event.store_backup_downloaded_part", "by", by)
		}
		return cat.T("event.store_backup_downloaded_by", "by", by)
	},
	"upstream_up": func(cat *ui.Catalog, e core.Event) string {
		if e.UpstreamServer != "" {
			return cat.T("event.upstream_up_server", "server", serverHost(e.UpstreamServer))
		}
		return ""
	},
	"password_link_created": func(cat *ui.Catalog, e core.Event) string {
		if by, ok := e.Data["by"].(string); ok && by != "" {
			return cat.T("event.password_link_created_by", "by", by)
		}
		return ""
	},
	"approval_decided": func(cat *ui.Catalog, e core.Event) string {
		if key, ok := decisionKeys[decisionOf(e)]; ok {
			return cat.T(key)
		}
		return ""
	},
	"attack_start":         sprayText,
	"password_breached":    markText,
	"password_must_change": markText,
	"technical_login_failed": func(cat *ui.Catalog, e core.Event) string {
		if n, ok := e.Data["count"].(float64); ok && n > 0 {
			return cat.T("event.technical_login_failed") + ": " + cat.N("count.wrong_passwords", int(n))
		}
		return ""
	},
	"breached_passwords_found": func(cat *ui.Catalog, e core.Event) string {
		if n, ok := e.Data["count"].(float64); ok && n >= 1 {
			return cat.N("event.breached_passwords_found_n", int(n))
		}
		return ""
	},
}

// decisionKeys are the texts of the end of a request to confirm a sign-in.
var decisionKeys = map[string]string{"approved": "event.approval.approved", "denied": "event.approval.denied", decisionNotMe: "event.approval.not_me",
	"timeout": "event.approval.timeout", "canceled": "event.approval.canceled"}

// decisionNotMe is the answer «This was not me»: somebody else probably
// knows the password.
const decisionNotMe = "not_me"

// decisionOf is the end of a request an event tells of; "" for any other
// event.
func decisionOf(e core.Event) string {
	d, ok := e.Data["decision"].(string)
	if !ok || e.Event != "approval_decided" {
		return ""
	}
	return d
}

// markKeys are the texts of a password of the console or of an
// application found in the list of breached passwords or that must be
// changed; the main password has the text of the type.
var markKeys = map[string]string{
	"password_breached/" + core.AgeKindConsole: "event.password_breached_console", "password_breached/" + core.AgeKindApp: "event.password_breached_app",
	"password_must_change/" + core.AgeKindConsole: "event.password_must_change_console",
	"password_must_change/" + core.AgeKindApp:     "event.password_must_change_app",
}

// changeByKeys name the administrator who asked for a change, by the kind
// of the password.
var changeByKeys = map[string]string{
	core.AgeKindMain: "event.password_must_change_by", core.AgeKindConsole: "event.password_must_change_console_by",
	core.AgeKindApp: "event.password_must_change_app_by",
}

// markText describes a password found in the list of breached passwords
// or that must be changed by its kind, and the administrator who asked
// for the change.
func markText(cat *ui.Catalog, e core.Event) string {
	if by, ok := e.Data["by"].(string); ok && by != "" && e.Event == "password_must_change" {
		if key, ok := changeByKeys[markKind(e)]; ok {
			return cat.T(key, "by", by)
		}
	}
	return cat.T(markKey(e))
}

// markKey is the text of a marked password by its kind.
func markKey(e core.Event) string {
	if key, ok := markKeys[e.Event+"/"+markKind(e)]; ok {
		return key
	}
	return eventKeys[e.Event]
}

// markKind is the kind of the password an event names; "" without one.
func markKind(e core.Event) string {
	if kind, ok := e.Data["kind"].(string); ok {
		return kind
	}
	return ""
}

// upstreamDownText describes a server that went down: refused, or with
// the cause of the failure.
func upstreamDownText(cat *ui.Catalog, e core.Event) string {
	if e.Data["state"] == "refused" {
		if e.UpstreamServer != "" {
			return cat.T("event.upstream_refused_server", "server", serverHost(e.UpstreamServer))
		}
		return cat.T("event.upstream_refused")
	}
	if e.UpstreamServer == "" {
		return ""
	}
	if class, ok := e.Data["class"].(string); ok {
		if ct := causeText(cat, &core.Cause{Class: class}); ct != "" {
			key := "event.upstream_down_cause"
			if class == "timeout" {
				key = "event.upstream_no_answer"
			}
			return cat.T(key, "server", serverHost(e.UpstreamServer), "cause", ct)
		}
	}
	return cat.T("event.upstream_down_server", "server", serverHost(e.UpstreamServer))
}

// suspendedText describes the stop of the binds of the service account
// with the result the directory gave.
func suspendedText(cat *ui.Catalog, e core.Event) string {
	cause := core.Cause{Class: core.CauseServiceBind}
	// A number of a JSON document is a float64.
	if code, ok := e.Data["reason_code"].(float64); ok {
		cause.ResultCode = int(code)
	}
	if data, ok := e.Data["ad_data"].(string); ok {
		cause.ADData = data
	}
	server := e.UpstreamServer
	if s, ok := e.Data["server"].(string); ok && s != "" {
		server = s
	}
	if ct := causeText(cat, &cause); server != "" && ct != "" {
		return cat.T("event.upstream_stopped", "server", serverHost(server), "cause", ct)
	}
	return ""
}

// refusedLoginText describes a sign-in refused because the directory
// refuses the service account.
func refusedLoginText(cat *ui.Catalog, e core.Event) string {
	if e.Reason == "service_refused" {
		return cat.T("event.login_service_refused")
	}
	return ""
}

// blockedKeys are the texts of a sign-in refused for inactivity or by an
// application that gets no data of people; other refusals have the text of
// the type.
var blockedKeys = map[string]string{
	"account_inactive": "event.bind_blocked_account_inactive", "app_inactive": "event.bind_blocked_app_inactive",
	"recipient_closed": "event.bind_blocked_recipient_closed",
}

// blockedLoginText describes a sign-in refused for a cause of blockedKeys.
func blockedLoginText(cat *ui.Catalog, e core.Event) string {
	if key, ok := blockedKeys[e.Reason]; ok {
		return cat.T(key)
	}
	return ""
}

// attackAddresses returns the addresses an attack comes from.
func attackAddresses(e core.Event) []string {
	list, ok := e.Data["ips"].([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		if s, ok := v.(string); ok && s != "" {
			out = append(out, s)
		}
	}
	return out
}

// sprayText describes the start of password spraying: how many accounts
// were tried. It is empty for another kind of attack.
func sprayText(cat *ui.Catalog, e core.Event) string {
	if kind, ok := e.Data["kind"].(string); !ok || kind != "spray" {
		return ""
	}
	// A number of a JSON document is a float64.
	n, ok := e.Data["accounts_count"].(float64)
	if !ok || n < 1 {
		return ""
	}
	if len(attackAddresses(e)) == 1 {
		return cat.N("event.spray_one", int(n))
	}
	return cat.N("event.spray", int(n))
}

func eventOf(cat *ui.Catalog, e core.Event, now time.Time) eventView {
	v := eventView{Text: eventText(cat, e), Account: e.Account, Address: e.ClientIP}
	if ips := attackAddresses(e); v.Address == "" && len(ips) == 1 {
		v.Address = ips[0]
	}
	if t := e.Time(); !t.IsZero() {
		v.ISO, v.Time = ui.ISO(t), cat.ClockOrDay(t, now)
	}
	switch {
	case e.Event == "upstream_service_bind_suspended":
		v.Class = "event-bad"
	case e.Level == "high":
		v.Class = "event-warn"
	}
	return v
}
