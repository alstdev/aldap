package notify

// This file: what a notification carries (SPEC §3.4 «[notify]»). A message
// leaves the organization through a third-party service (a messenger, a push
// server, a mail provider), so it carries no personal data: no account name or
// account hash, no client address or port, no connection id, no DN, no name of
// a person (an administrator included) and no free text typed by a person. It
// tells what happened, where and how much; the details are in the console and
// in the event log. Every template, the built-in and the administrator's ones,
// and the default webhook body receive the record after scrub.

import (
	"reflect"
	"regexp"

	"aldap/internal/events"
)

// attackData are the data keys of attack_start, attack_summary and
// attack_end a notification keeps; data.ips becomes data.sources_count.
var attackData = []string{"kind", "attack_id", "accounts_count", "failures", "rate_per_min", "first_seen", "last_seen"}

// upstreamData are the data keys of upstream_down and upstream_up: the server
// URL, the state, the reason and the class of the cause, and the LDAP result
// and the data code of Active Directory of a refused service bind.
var upstreamData = []string{"server", "state", "reason", "consecutive", "class", "reason_code", "ad_data"}

// notifyData lists, per event type, the data keys a notification keeps. A
// type that is not listed keeps no data. A key is listed only when no event
// of that type puts personal data or free text in it.
var notifyData = map[string][]string{
	events.AttackStart:                  attackData,
	events.AttackSummary:                attackData,
	events.AttackEnd:                    attackData,
	events.Lock:                         {"target", "scope", "profile", "until", "source", "failures"},
	events.Unlock:                       {"target", "scope", "profile", "source"},
	events.Lockdown:                     {"state", "source"},
	events.UpstreamDown:                 upstreamData,
	events.UpstreamUp:                   upstreamData,
	events.UpstreamServiceBindSuspended: {"server", "reason_code", "ad_data"},
	events.CertExpiring:                 {"days_left", "not_after"},
	events.CertRenewed:                  {"not_after"},
	events.Honeytoken:                   {"op"},
	events.StoreLocked:                  {"reason"},
	events.StoreUnlocked:                {"reason"},
	events.LocalBlockSet:                {"until", "source"},
	events.LocalBlockRemoved:            {"source"},
	events.AccountHeld:                  {"upstream", "reason", "accounts"},
	events.AccountAdmitted:              {"upstream", "as"},
	events.SyncHeld:                     {"profile", "before", "lost", "percent"},
	events.SyncApproved:                 {"profile", "before", "lost", "percent"},
	events.SyncRejected:                 {"profile", "before", "lost", "percent"},
	events.SyncExpiryWarning:            {"profile", "before", "changed", "percent", "earliest"},
	events.StoreKeysMigrated:            {"upstream", "moved", "left"},
	events.ReplicaSynced:                {"age_s", "entries"},
	events.ReplicaSyncFailed:            {"age_s", "entries"},
	events.StaleServed:                  {"age_s", "entries"},
	events.OpDenied:                     {"op"},
	events.ConfigReload:                 {"ok"},
	events.StoreBackupDone:              {"bytes", "keep"},
	events.StoreBackupDownloaded:        {"bytes", "complete"},
	// The application and the kind of the account; the reason stays
	// as the code at the top level.
	events.WebSessionEnded: {"app", "kind"},
	events.ServerRequest:   {"action", "kind"},
	// The place only; the account stays in the console and the log.
	events.BrowserLearned: {"place"},
	events.BrowserRemoved: {"place"},
	// The application stays at the top level; the account, the address and
	// the identifier of the request, which opens it on the user page, stay
	// in the console and the log (SPEC §36.3).
	events.ApprovalDecided: {"decision"},
	events.ApprovalPaused:  {"cause", "until"},
	// The name of a trusted system is that of an API token. by and reason
	// carry a person or free text in other events: no channel gets them.
	events.ApprovalRefused:    {"cause"},
	events.SystemConnected:    {"system"},
	events.SystemDisconnected: {"system"},
	// Where the values now come from and the names of the keys (SPEC
	// §33.4); never a value or who changed them.
	events.ConfigChanged: {"origin"},
	// The application, the receiver of events or the token, and the code of
	// the cause; never the place, the ground or who changed them (SPEC
	// §47.5).
	events.RecipientBlocked:  {"kind", "name", "reason", "refused"},
	events.RecipientChanged:  {"kind", "name"},
	events.StoreBackupFailed: {"reason"},
	events.DiskLow:           {"volume", "free_percent"},
	// Which log and record; neither names anybody.
	events.PrivacySealFailed:   {"reason"},
	events.PrivacyLogMismatch:  {"log", "reason", "number", "seal"},
	events.LogMismatch:         {"log", "reason", "number", "seal"},
	events.LogRecordsLost:      {"log", "count"},
	events.LogUnchecked:        {"log"},
	events.EndedAccessRepeated: {"deleted", "disabled", "expired", "blocked"},
	events.EndedAccessFailed:   {"reason"},
	events.DiskOK:              {"volume", "free_percent"},
	events.BreachedListUpdated: {"source_host", "entries"},
	events.BreachedListFailed:  {"source_host", "reason"},
	events.BreachedListMissing: {"sources"},
	// The application and how many; the address stays in the console and
	// the log (SPEC §43.7).
	events.TechnicalLoginFailed: {"profile", "count"},
	// The count only: password_breached and password_must_change name
	// a person and are refused in the events of a channel (SPEC §31.9).
	events.BreachedPasswordsFound: {"count"},
	// The application; who connected the app and from where stay in the
	// log (SPEC §35.6).
	events.TOTPSelfEnrolled: {"profile"},
	// The own directory and personal data: the account, the name of an
	// administrator (by) and a DN (target) stay in the console and the log.
	events.DirChanged:          {"kind", "action"},
	events.DirImport:           {"format", "created", "updated", "unchanged", "skipped", "passwords"},
	events.NoticePublished:     {"version"},
	events.DataRequestCreated:  {"type", "source"},
	events.DataRequestReminder: {"type", "term", "date"},
	events.DataRequestClosed:   {"type", "outcome"},
	events.DataDeleted:         {"kind", "count", "rule"},
	events.DataAnonymised:      {"kind", "count", "rule"},
	events.DeletionHeld:        {"count"},
	events.DeletionPlanned:     {"count", "at"},
	events.BreachCreated:       {"id"},
	events.BreachUpdated:       {"id"},
	events.BreachClosed:        {"id"},
	events.BreachReminder:      {"id", "ends"},
}

// codeRe matches a reason code (invalid_password, upstream_error): a top-level
// reason in another form may be free text and is dropped.
var codeRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// keyNameRe matches the name of a key of the configuration.
var keyNameRe = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.\-\[\]]{0,255}$`)

// scrub returns the record a notification may carry: the event without
// personal data (see the file comment). The original record is not changed.
func scrub(r events.Record) events.Record {
	out := events.Record{
		Schema: r.Schema, TS: r.TS, ID: r.ID, Seq: r.Seq, Event: r.Event, Level: r.Level, Host: r.Host,
		Profile: r.Profile, TLS: r.TLS, Failures: r.Failures, Upstream: r.Upstream,
		UpstreamServer: r.UpstreamServer, DurationMS: r.DurationMS, Time: r.Time,
		Data: map[string]any{},
	}
	if codeRe.MatchString(r.Reason) {
		out.Reason = r.Reason
	}
	for _, k := range notifyData[r.Event] {
		if v, ok := r.Data[k]; ok && scalar(v) {
			out.Data[k] = v
		}
	}
	switch r.Event {
	case events.AttackStart, events.AttackSummary, events.AttackEnd:
		if n, ok := count(r.Data["ips"]); ok {
			out.Data["sources_count"] = n
		}
	case events.ConfigChanged:
		if keys := keyNames(r.Data["keys"]); len(keys) > 0 {
			out.Data["keys"] = keys
		}
	}
	return out
}

// scalar reports whether v is a single value (string, number, bool): a list
// or a map under an allowed key is dropped, so it cannot carry names.
func scalar(v any) bool {
	k := reflect.ValueOf(v).Kind()
	return k == reflect.String || k == reflect.Bool || (k >= reflect.Int && k <= reflect.Float64)
}

// maxNotifyKeys bounds the names of keys of config_changed in one
// message; the event log has them all.
const maxNotifyKeys = 32

// keyNames returns the names of the keys of the configuration in v: the
// strings that look like a key (letters, digits, "_", "-", "." and the
// brackets of an array), at most maxNotifyKeys; anything else is
// dropped, so the list cannot carry a value.
func keyNames(v any) []string {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || rv.Kind() != reflect.Slice {
		return nil
	}
	out := make([]string, 0, min(rv.Len(), maxNotifyKeys))
	for i := 0; i < rv.Len() && len(out) < maxNotifyKeys; i++ {
		s, ok := rv.Index(i).Interface().(string)
		if ok && keyNameRe.MatchString(s) {
			out = append(out, s)
		}
	}
	return out
}

// count returns the length of a list.
func count(v any) (int, bool) {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || (rv.Kind() != reflect.Slice && rv.Kind() != reflect.Array) {
		return 0, false
	}
	return rv.Len(), true
}
