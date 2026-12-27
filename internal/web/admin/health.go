package admin

import (
	"net/http"
	"strings"
	"time"

	"aldap/internal/web"
	"aldap/internal/web/core"
	"aldap/internal/web/ui"
)

// pathCheck asks the core to check the directory servers again at once
// (SPEC §32.4, «Check now»).
const pathCheck = "/upstreams/check"

// refusedView is the banner of the overview while a directory refuses
// the service account (SPEC §32.4).
type refusedView struct {
	Text string
	Hint string
}

// backupView is the card of the scheduled copies of the storage.
type backupView struct {
	State ui.Chip
	// Last names the last good copy when the chip says something else.
	Last string
	Keep string
	Note string
}

// kxView counts the client TLS handshakes of the last day by kind of key
// exchange.
type kxView struct{ PostQuantum, Classic string }

// weakerView is one weaker setting of the configuration file.
type weakerView struct {
	Code string
	Text string
	// Lang is "en" for the text of the core, which the page has no
	// translation of.
	Lang string
}

// postQuantum reports a hybrid key exchange group with ML-KEM.
func postQuantum(group string) bool {
	return strings.Contains(strings.ToUpper(group), "MLKEM")
}

// causeText says in a few words why a directory server cannot be used;
// empty when the page has nothing to add to the state.
func causeText(cat *ui.Catalog, c *core.Cause) string {
	if c == nil {
		return ""
	}
	switch c.Class {
	case core.CauseServiceBind:
		switch {
		case c.ADData != "" && cat.Has("cause.ad."+c.ADData):
			return cat.T("cause.ad." + c.ADData)
		case c.ADData != "":
			return cat.T("cause.ad_unknown", "data", c.ADData)
		case c.ResultCode == ldapInvalidCredentials:
			return cat.T("cause.invalid")
		case c.ResultCode > 0:
			return cat.T("cause.code", "code", c.ResultCode)
		}
	case core.CauseStrongerAuth, "dns", "connect_refused", "timeout", "connect", "tls":
		return cat.T("cause." + c.Class)
	}
	return ""
}

// ldapInvalidCredentials is the LDAP result of a wrong name or password.
const ldapInvalidCredentials = 49

// serverOf describes one directory server. stopped: the binds of the
// service account of its directory are stopped, so the other servers are
// not checked either.
func serverOf(cat *ui.Catalog, s core.UpstreamServer, stopped bool, now time.Time) serverView {
	v := serverView{Host: serverHost(s.URL)}
	since := func(key string) {
		if s.Since != nil {
			v.Since = cat.T(key, "time", cat.ClockOrDay(*s.Since, now))
		}
	}
	switch {
	case s.State == "refused":
		text := cat.T("overview.servers.refused")
		if ct := causeText(cat, s.Cause); ct != "" {
			text = cat.T("overview.servers.refused_cause", "cause", ct)
		}
		v.State = ui.Chip{Kind: "bad", Text: text}
		if s.Suspended {
			since("overview.servers.stopped_at")
		} else {
			since("overview.servers.since")
		}
	case stopped:
		v.State = ui.Chip{Text: cat.T("overview.servers.not_checked")}
	case s.State == "up":
		v.State = serverChip(cat, s, now)
		if s.KeyExchange != "" {
			key := "overview.servers.kx_classic"
			if postQuantum(s.KeyExchange) {
				key = "overview.servers.kx_pq"
			}
			v.KX = cat.T(key, "group", s.KeyExchange)
		}
	case s.State == "down":
		text := cat.T("overview.servers.down")
		if ct := causeText(cat, s.Cause); ct != "" {
			key := "overview.servers.down_cause"
			if s.Cause.Class == "timeout" {
				key = "overview.servers.no_answer"
			}
			text = cat.T(key, "cause", ct)
		}
		v.State = ui.Chip{Kind: "warn", Text: text}
		since("overview.servers.since")
	default:
		v.State = serverChip(cat, s, now)
	}
	return v
}

// suspended reports a directory whose binds of the service account are
// stopped after a refusal of its password.
func suspended(up core.Upstream) bool {
	for _, s := range up.Servers {
		if s.Suspended {
			return true
		}
	}
	return false
}

// refusedOf is the banner while a directory refuses the service account;
// nil while none does.
func refusedOf(cat *ui.Catalog, ov core.Overview) *refusedView {
	for _, up := range ov.Upstreams {
		if !up.Refused {
			continue
		}
		for _, s := range up.Servers {
			if s.State != "refused" {
				continue
			}
			ct := causeText(cat, s.Cause)
			if ct == "" {
				ct = cat.T("cause.refused")
			}
			parts := []string{cat.T("overview.refused.answer", "server", serverHost(s.URL), "cause", ct)}
			hint := cat.T("overview.refused.hint_other")
			if s.Suspended {
				parts = append(parts, cat.T("overview.refused.stopped"))
				hint = cat.T("overview.refused.hint")
			}
			switch {
			case ov.CopyOnRefusal:
				parts = append(parts, cat.T("overview.refused.effect_copy"))
			case core.OwnPasswords(ov.Mode):
				parts = append(parts, cat.T("overview.refused.effect"))
			default:
				parts = append(parts, cat.T("overview.refused.effect_proxy"))
			}
			return &refusedView{Text: strings.Join(parts, " "), Hint: hint}
		}
	}
	return nil
}

// backupOf is the card of the scheduled copies; nil while they are off.
func backupOf(cat *ui.Catalog, b *core.StoreBackup, now time.Time) *backupView {
	if b == nil {
		return nil
	}
	v := &backupView{}
	last := ""
	if b.Last != nil {
		if t, n := b.Last.Local(), now.Local(); t.Year() == n.Year() && t.YearDay() == n.YearDay() {
			last = cat.T("overview.backup.last_today", "time", cat.Clock(*b.Last))
		} else {
			last = cat.T("overview.backup.last_on", "day", cat.Day(*b.Last, now), "time", cat.Clock(*b.Last))
		}
	}
	switch {
	case b.Failed != "":
		v.State = ui.Chip{Kind: "bad", Text: cat.T("overview.backup.failed")}
		v.Last = last
	case last == "":
		v.State = ui.Chip{Text: cat.T("overview.backup.none")}
	case b.Stale:
		v.State = ui.Chip{Kind: "warn", Text: last}
		v.Note = cat.T("overview.backup.stale")
	default:
		v.State = ui.Chip{Kind: "ok", Text: last}
	}
	if b.Ahead > 0 && v.Note == "" {
		v.Note = cat.T("overview.backup.ahead")
	}
	if every, err := time.ParseDuration(b.Every); err == nil && every == 24*time.Hour {
		v.Keep = cat.N("overview.backup.keep_daily", b.Keep)
	} else if err == nil && every > 0 {
		v.Keep = cat.N("overview.backup.keep_every", b.Keep, "span", cat.Span(every))
	}
	return v
}

// kxOf counts the key exchanges of the last day; nil without any
// handshake.
func kxOf(cat *ui.Catalog, k core.KeyExchangeDay) *kxView {
	if k.PostQuantum == 0 && k.Classic == 0 {
		return nil
	}
	return &kxView{PostQuantum: cat.N("overview.kx.pq", k.PostQuantum), Classic: cat.N("overview.kx.classic", k.Classic)}
}

// egressOf shows what of the outgoing connections of the web containers is
// limited (SPEC §43.5); a state the page does not know is not shown.
func egressOf(cat *ui.Catalog, list []core.WebContainer) []egressView {
	var out []egressView
	for _, c := range list {
		page, ok := alertPages[c.App]
		if !ok {
			continue
		}
		v := egressView{Page: cat.T(page), Name: c.Name}
		switch c.Egress {
		case "tcp_udp":
			v.State = ui.Chip{Kind: "ok", Text: cat.T("overview.egress.all")}
		case "tcp":
			v.State, v.Note = ui.Chip{Kind: "ok", Text: cat.T("overview.egress.tcp")}, cat.T("overview.egress.tcp_note")
		case "none":
			v.State, v.Note = ui.Chip{Kind: "warn", Text: cat.T("overview.egress.none")}, cat.T("overview.egress.none_note")
		default:
			continue
		}
		out = append(out, v)
	}
	return out
}

// weakerOf describes the weaker settings the core reports. A setting the
// page knows reads in the language of the page; any other shows the key
// and the text of the core.
func weakerOf(cat *ui.Catalog, ov core.Overview) []weakerView {
	hosts := map[string]string{}
	for _, up := range ov.Upstreams {
		if len(up.Servers) > 0 {
			hosts[up.Name] = serverHost(up.Servers[0].URL)
		}
	}
	out := make([]weakerView, 0, len(ov.Warnings))
	for _, w := range ov.Warnings {
		out = append(out, weakerText(cat, w, hosts))
	}
	return out
}

func weakerText(cat *ui.Catalog, w core.SettingWarning, hosts map[string]string) weakerView {
	parts := strings.Split(w.Key, ".")
	switch {
	case w.Key == "web.admin.include_disabled":
		return weakerView{Code: "[web.admin] include_disabled = true", Text: cat.T("overview.weaker.admin_include_disabled")}
	case w.Key == "web.portal.self_enroll_until":
		return weakerView{Code: "[web.portal] self_enroll_until", Text: cat.T("overview.weaker.self_enroll")}
	case w.Key == "web.portal.username_hint_text":
		return weakerView{Code: "[web.portal] username_hint_text", Text: cat.T("overview.weaker.username_hint_text")}
	case w.Key == "privacy.signin_history_days", w.Key == "events.syslog":
		return logsText(cat, w.Key)
	case w.Key == "totp.tolerance":
		return weakerView{Code: "[totp] tolerance = 1", Text: cat.T("overview.weaker.totp_tolerance")}
	case w.Key == "directory.on_service_refusal":
		return weakerView{Code: `[directory] on_service_refusal = "use_copy"`, Text: cat.T("overview.weaker.use_copy")}
	case parts[len(parts)-1] == "allow_plaintext":
		return unencryptedText(cat, w.Key)
	case parts[len(parts)-1] == "legacy_ciphers":
		return oldCiphersText(cat, parts)
	case len(parts) == 3 && parts[0] == "profile" && parts[2] == "include_disabled":
		return weakerView{Code: w.Key + " = true", Text: cat.T("overview.weaker.include_disabled", "app", parts[1])}
	case len(parts) == 3 && parts[0] == "profile" && parts[2] == "on_service_refusal":
		return weakerView{Code: w.Key + ` = "use_copy"`, Text: cat.T("overview.weaker.use_copy_app", "app", parts[1])}
	case len(parts) == 3 && parts[0] == "upstream" && parts[2] == "disabled_filter" && hosts[parts[1]] != "":
		return weakerView{Code: "[[upstream]] " + parts[1], Text: cat.T("overview.weaker.disabled_filter", "host", hosts[parts[1]])}
	}
	if w.Message == "" {
		// Without the permission of the server the core names the key only.
		return weakerView{Code: w.Key, Text: cat.T("overview.weaker.unnamed")}
	}
	return weakerView{Code: w.Key, Text: w.Message, Lang: "en"}
}

// logsText is the line of a short term of the events, or of events no other
// system receives (SPEC §47.6).
func logsText(cat *ui.Catalog, key string) weakerView {
	if key == "events.syslog" {
		return weakerView{Code: "[events.syslog], [[events.webhook]]", Text: cat.T("overview.weaker.no_receiver")}
	}
	return weakerView{Code: "[privacy] signin_history_days", Text: cat.T("overview.weaker.short_history")}
}

// oldCiphersText is the line of accepted old cipher suites, of every
// listener or of one application (SPEC §43.3).
func oldCiphersText(cat *ui.Catalog, parts []string) weakerView {
	if len(parts) == 4 && parts[0] == "profile" {
		return weakerView{Code: strings.Join(parts, ".") + " = true", Text: cat.T("overview.weaker.legacy_ciphers_app", "app", parts[1])}
	}
	return weakerView{Code: "[tls] legacy_ciphers = true", Text: cat.T("overview.weaker.legacy_ciphers")}
}

// unencryptedText is the line of an allowed connection without encryption (SPEC
// §42.9).
func unencryptedText(cat *ui.Catalog, key string) weakerView {
	switch {
	case strings.HasPrefix(key, "events.syslog."):
		return weakerView{Code: "[events.syslog] allow_plaintext = true", Text: cat.T("overview.weaker.plain_syslog")}
	case strings.HasPrefix(key, "events.webhook["):
		return weakerView{Code: key + " = true", Text: cat.T("overview.weaker.plain_webhook")}
	}
	return weakerView{Code: key + " = true", Text: cat.T("overview.weaker.plain_channel")}
}

// checkNow asks the core to check every directory server again at once
// (SPEC §32.4); a role below admin does not see the button and is
// refused.
func (h *Handler) checkNow(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "overview.title")
	if !ok {
		return
	}
	switch h.run(w, r, p, pathHome, func() error { return h.core.AdminCheckUpstreams(r.Context(), p.who) }) {
	case done:
		web.Redirect(w, withNotice(pathHome, "checked"))
	case invalid:
		h.Fail(w, r, http.StatusBadRequest)
	case answered:
	}
}
