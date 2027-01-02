// Package events defines the ALDAP event record (SPEC §6, aldap.event.v1),
// the sink interface producers emit to, the process-wide Bus that wraps
// events into the envelope (ts, id, seq, host), keeps the ring buffer and
// fans records out to the configured sinks (stdout, file, syslog, webhook).
package events

import (
	"context"
	"log/slog"
	"time"
)

// Event kinds emitted by the daemon (SPEC §6). The list mirrors the enum of
// docs/events.schema.json.
const (
	BindOK         = "bind_ok"
	BindFail       = "bind_fail"
	BindBlocked    = "bind_blocked"
	Lock           = "lock"
	Unlock         = "unlock"
	AttackStart    = "attack_start"
	AttackSummary  = "attack_summary"
	AttackEnd      = "attack_end"
	Recon          = "recon"
	Anomaly        = "anomaly"
	Honeytoken     = "honeytoken"
	Search         = "search"
	OpDenied       = "op_denied"
	SessionSummary = "session_summary"
	RateLimited    = "rate_limited"
	Tarpit         = "tarpit"
	Lockdown       = "lockdown"
	UpstreamDown   = "upstream_down"
	UpstreamUp     = "upstream_up"
	// UpstreamServiceBindSuspended reports that the directory refused the
	// credentials of the service account and its binds stopped (SPEC
	// §32.4).
	UpstreamServiceBindSuspended = "upstream_service_bind_suspended"
	StaleServed                  = "stale_served"
	ReplicaSyncFailed            = "replica_sync_failed"
	ReplicaSynced                = "replica_synced"
	CertExpiring                 = "cert_expiring"
	CertRenewed                  = "cert_renewed"
	ConfigReload                 = "config_reload"
	InsecureConfig               = "insecure_config"
	ShadowDiff                   = "shadow_diff"
	APICall                      = "api_call"
	APIDenied                    = "api_denied"
	Startup                      = "startup"
	Shutdown                     = "shutdown"
	StoreLocked                  = "store_locked"
	StoreUnlocked                = "store_unlocked"
	LocalBlockSet                = "local_block_set"
	LocalBlockRemoved            = "local_block_removed"
	SyncHeld                     = "sync_held"
	SyncApproved                 = "sync_approved"
	SyncRejected                 = "sync_rejected"
	SyncExpiryWarning            = "sync_expiry_warning"
	StoreKeysMigrated            = "store_keys_migrated"
	// AccountHeld reports accounts nobody signs in with until an administrator
	// looks at them: one has a name that belonged to another entry of the
	// directory (HeldName, SPEC §50.3), or a record key stands in two places
	// (HeldKey, SPEC §50.2).
	AccountHeld = "account_held"
	// AccountAdmitted reports the decision about a name: who made it, and
	// whether it is the same person or another one.
	AccountAdmitted = "account_admitted"
	// StoreBackupDone reports a scheduled copy of the store (SPEC §16.1):
	// its file name and size.
	StoreBackupDone = "store_backup_done"
	// StoreBackupFailed reports a scheduled copy that was not made, or a
	// rotation that failed; the copies already there stay.
	StoreBackupFailed = "store_backup_failed"
	// PrivacyLogMismatch reports a record of the log of actions with
	// personal data that does not match its chain or its seals (SPEC
	// §42.4); it names nobody.
	PrivacyLogMismatch = "privacy_log_mismatch"
	// PrivacySealFailed reports that the seal of the logs is not written.
	PrivacySealFailed = "privacy_seal_failed"
	// LogMismatch reports a record of any log that does not match its chain
	// or its seals (SPEC §43.6); it names nobody.
	LogMismatch = "log_mismatch"
	// LogRecordsLost reports records of a log that were never written.
	LogRecordsLost = "log_records_lost"
	// LogUnchecked reports a log the check could not read (SPEC §43.6).
	LogUnchecked = "log_unchecked"
	// EndedAccessRepeated reports a store older than the list of deleted
	// and blocked people: how many were marked for deletion, disabled and
	// blocked again before anybody signed in (SPEC §42.12). It names
	// nobody.
	EndedAccessRepeated = "ended_access_repeated"
	// EndedAccessFailed reports that this list cannot be written, has
	// lines of another origin, or was gone.
	EndedAccessFailed = "ended_access_failed"
	// StoreBackupDownloaded reports a copy of the store taken through the
	// API: who took it, from which address, how much and whether whole.
	StoreBackupDownloaded = "store_backup_downloaded"
	// DiskLow reports a volume with less free space than
	// server.disk_free_warn_percent, DiskOK the end of it (SPEC §42.2):
	// what the server keeps there and the free space, never a path.
	DiskLow = "disk_low"
	DiskOK  = "disk_ok"
	// BreachedListUpdated reports a new copy of a list of breached
	// passwords by link (SPEC §31.8): the host of the link only, never the
	// link, and the number of entries.
	BreachedListUpdated = "breached_list_updated"
	// BreachedListFailed reports a download that failed: the host and the
	// reason; the previous copy stays.
	BreachedListFailed = "breached_list_failed"
	// BreachedListMissing reports that new passwords have to be compared
	// with a list and there is none yet: the number of links.
	BreachedListMissing = "breached_list_missing"
	// TechnicalLoginFailed reports wrong passwords of the technical login
	// of an application from an address the login signs in from (SPEC
	// §43.7): the number since the event before.
	TechnicalLoginFailed = "technical_login_failed"

	PasswordSet     = "password_set"
	PasswordChanged = "password_changed"
	// AppPasswordSet reports a new password of an application (SPEC
	// §31.5): the profile and whether it was generated or chosen.
	AppPasswordSet = "app_password_set"
	// AppPasswordRevoked reports a password of an application revoked by
	// the person, an administrator or a reset of the own password.
	AppPasswordRevoked = "app_password_revoked"
	// PasswordBreached reports a password found in the list of breached
	// passwords at a sign-in (SPEC §31.9): the account, the kind and the
	// profile, never the password; once per password.
	PasswordBreached = "password_breached"
	// PasswordMustChange reports a password that must be changed before
	// anything else: the kind, the cause (admin, breached, separator) and the
	// administrator.
	PasswordMustChange = "password_must_change"
	// BreachedPasswordsFound is the only notice of breached passwords for
	// the channels: how many were found, without names.
	BreachedPasswordsFound = "breached_passwords_found"
	// AccountInactiveLocked reports an account locked in ALDAP for
	// inactivity (SPEC §34): the account and the limit (after).
	AccountInactiveLocked = "account_inactive_locked"
	// AppAccessInactive reports access of an account to an application
	// taken away for inactivity (SPEC §34): the account, the profile and
	// the limit (after).
	AppAccessInactive = "app_access_inactive"
	// AccountInactiveRestored reports an account locked for inactivity
	// given back (SPEC §34.4): who (by) and where (source).
	AccountInactiveRestored = "account_inactive_restored"
	// AppAccessRestored reports access to an application given back
	// after a lock for inactivity (SPEC §34.4): the profile, who (by) and
	// where (source: panel, api, cli or portal).
	AppAccessRestored = "app_access_restored"
	// PasswordCaptured reports a password the directory an account was
	// moved from accepted at a sign-in, kept as its own password (SPEC
	// §26.3).
	PasswordCaptured    = "password_captured"
	PasswordLinkCreated = "password_link_created"
	PasswordLinkUsed    = "password_link_used"
	PasswordLinkRevoked = "password_link_revoked"
	TOTPEnrolled        = "totp_enrolled"
	TOTPReset           = "totp_reset"
	// TOTPMerged reports the 2FA of an account brought to one secret at
	// the update to one 2FA per account (SPEC §32.1).
	TOTPMerged   = "totp_merged"
	SelfEnrolled = "self_enrolled"
	// TOTPSelfEnrolled reports that a person connected 2FA in the window
	// of [web.portal] self_enroll_until, without a link (SPEC §35.4); it
	// comes with totp_enrolled, for the notifications of administrators.
	TOTPSelfEnrolled = "totp_self_enrolled"
	// ConsolePasswordSet reports a console password set with a link or
	// changed in the console (SPEC §32.2); never the password.
	ConsolePasswordSet = "console_password_set"
	// PasswordRemoved reports an own password an administrator removed:
	// the person signs in to the user page with the password of the
	// directory again (SPEC §35.7).
	PasswordRemoved = "password_removed"
	// ConsolePasswordRemoved reports a console password removed because
	// the account lost its role in the console (SPEC §32.2).
	ConsolePasswordRemoved = "console_password_removed"

	WebLoginOK   = "web_login_ok"
	WebLoginFail = "web_login_fail"
	WebBlocked   = "web_blocked"
	// WebSessionEnded reports a session of the console or of the user page
	// the core ended for its protection (SPEC §33.7, §36.6): another
	// address and a missing signature (console only), a wrong or foreign
	// signature, a replaced cookie used again; or the sessions the person
	// ended on the account page (SPEC §42.14).
	WebSessionEnded = "web_session_ended"
	// BrowserLearned reports a trusted browser recorded by a sign-in with
	// the password and the 2FA code, BrowserRemoved one that is no longer
	// kept (SPEC §39.11); neither names the key.
	BrowserLearned = "browser_learned"
	BrowserRemoved = "browser_removed"
	// ApprovalRequested reports a sign-in that waits for the person to
	// confirm it, ApprovalDecided its end: the decision and who made it
	// (SPEC §36.4).
	ApprovalRequested = "approval_requested"
	ApprovalDecided   = "approval_decided"
	// ApprovalPaused reports that the sign-ins of an account that need an
	// approval are refused for a time: too many requests in a row without
	// an answer, or denied (SPEC §36.2).
	ApprovalPaused = "approval_paused"
	// ApprovalWindowOpened reports that a person opened sign-in to an
	// application ahead, ApprovalWindowUsed a sign-in the window let in and
	// ApprovalWindowClosed its end (SPEC §36.5).
	ApprovalWindowOpened = "approval_window_opened"
	ApprovalWindowUsed   = "approval_window_used"
	ApprovalWindowClosed = "approval_window_closed"
	// ApprovalRefused reports that an answer of a trusted system was not
	// taken: the application does not take answers from it, or the person
	// it named is not the one of the request (SPEC §36.3).
	ApprovalRefused = "approval_refused"
	// SystemConnected reports a trusted system a person connected with a
	// code of the user page, SystemDisconnected the end of it (SPEC §36.7).
	SystemConnected    = "system_connected"
	SystemDisconnected = "system_disconnected"
	// ServerRequest reports a request of the admin console for a
	// permission of the server and its answer (SPEC §33.4, §33.8).
	ServerRequest = "server_request"
	// ConfigChanged reports keys of the configuration the console changed
	// at level 3 or returned to the file (SPEC §33.6, §33.8).
	ConfigChanged = "config_changed"
	// RecipientBlocked reports a recipient of data of people that gets none,
	// because its settings do not say where it keeps them; RecipientChanged
	// another place or ground of a recipient (SPEC §47.5).
	RecipientBlocked = "recipient_blocked"
	RecipientChanged = "recipient_changed"

	AdminAction = "admin_action"
	// AdminDenied reports an action refused because of the role of who
	// asked: a call of the console above the role, or a change of who has
	// a role of the console (SPEC §21.1).
	AdminDenied     = "admin_denied"
	SettingsChanged = "settings_changed"

	// DirChanged reports a change of the own directory (SPEC §25.8,
	// §29.1): what changed and the names of the fields, never their
	// values.
	DirChanged = "dir_changed"
	// DirImport reports an import applied to the own directory (SPEC
	// §26.1): the numbers of entries, never their values.
	DirImport = "dir_import"

	// NoticePublished reports a new version of the data processing
	// notice (SPEC §27.2, §29.1).
	NoticePublished = "notice_published"
	// NoticeAcknowledged reports that a person read the current version
	// of the notice.
	NoticeAcknowledged = "notice_acknowledged"
	// DataRequestCreated reports a new data request of a person (SPEC
	// §27.4); it names the type and where it came from, never the person
	// or the comment.
	DataRequestCreated = "data_request_created"
	// DataRequestReminder reports that a term of an open data request is
	// near: 2 working days before «consider», 5 days before «fulfill».
	DataRequestReminder = "data_request_reminder"
	// DataRequestClosed reports the decision on a data request, without the
	// answer.
	DataRequestClosed = "data_request_closed"
	// DataCopyPrepared reports that a copy of the data of a person was
	// formed (SPEC §27.3); it names the account and who formed it.
	DataCopyPrepared = "data_copy_prepared"
	// DataCopyDownloaded reports a download of a copy of data by the
	// person or, for a written request, by an administrator.
	DataCopyDownloaded = "data_copy_downloaded"
	// DataDeleted reports data of people deleted by a rule: the kind, the
	// count and the rule, never the content.
	DataDeleted = "data_deleted"
	// DataAnonymised reports accounts anonymised by a rule: the kind, the
	// count and the rule (SPEC §27.5).
	DataAnonymised = "data_anonymised"
	// DeletionPostponed reports a planned deletion an administrator
	// postponed: the account, who and until when.
	DeletionPostponed = "deletion_postponed"
	// DeletionHeld reports a pass of deletion held because it touches more
	// accounts than privacy.mass_guard; it carries the count only.
	DeletionHeld = "deletion_held"
	// DeletionPlanned warns a day before a pass of deletion: how many
	// accounts it touches and when, without names.
	DeletionPlanned = "deletion_planned"
	// BreachCreated reports a new record of a data breach (SPEC §27.10):
	// its id and who made it, never its content.
	BreachCreated = "breach_created"
	// BreachUpdated reports a change of a record of a data breach.
	BreachUpdated = "breach_updated"
	// BreachClosed reports that a data breach was closed with a summary.
	BreachClosed = "breach_closed"
	// BreachReminder warns that less than 24 hours are left of the 72-hour
	// countdown of an open data breach: its id and when it ends.
	BreachReminder = "breach_reminder"
)

// Reasons of account_held (data.reason).
const (
	HeldName = "name_held"
	HeldKey  = "key_repeated"
)

// Decisions of account_admitted (data.as).
const (
	AdmittedSame  = "same"
	AdmittedOther = "other"
)

// Levels.
const (
	LevelLow    = "low"
	LevelMedium = "medium"
	LevelHigh   = "high"
)

// KeyEmergency is the Key of the sign-ins of the emergency administrator of
// the console: of no person of the directory, whoever has the same name
// there. No record key equals it.
const KeyEmergency = "emergency"

// Event is one audit event before it is wrapped into the aldap.event.v1
// envelope. Zero-valued optional fields are omitted from the output.
type Event struct {
	// Event is the kind (bind_fail, search, ...).
	Event string
	// Level is low, medium or high.
	Level string
	// Profile is the [profile.<name>] name.
	Profile string
	// ConnID identifies the client connection ("c-7f3a").
	ConnID string
	// ClientIP and ClientPort describe the peer.
	ClientIP   string
	ClientPort int
	// TLS reports whether the client connection was encrypted (nil = unknown).
	TLS *bool
	// Account is the bind name as presented by the client (never a password).
	Account string
	// Key is the record key of the account (dirstate.Account.Key) when the
	// sender knows it. It ties the records of one person together in this
	// process and in the sign-in history: no sink and no API answer has it.
	// KeyEmergency: of no account.
	Key string
	// Reason is the event-specific reason (bind_fail, bind_blocked, rate_limited).
	Reason string
	// Failures is the failure counter that accompanies bind_fail and lock (0 = unset).
	Failures int
	// Upstream and UpstreamServer name the directory that served the request.
	Upstream       string
	UpstreamServer string
	// Duration is the request duration.
	Duration time.Duration
	// Data holds the event-specific fields of SPEC §6.
	Data map[string]any
}

// Sink receives events. Emit must not block for long and must never panic.
type Sink interface {
	Emit(Event)
}

// SinkFunc adapts a function to Sink.
type SinkFunc func(Event)

// Emit calls f.
func (f SinkFunc) Emit(e Event) { f(e) }

// Discard drops every event.
var Discard Sink = SinkFunc(func(Event) {})

// Attrs renders the event as slog attributes (for the interim slog sink and
// for tests). Passwords never reach an Event, so every field is loggable.
func (e Event) Attrs() []slog.Attr {
	out := []slog.Attr{slog.String("event", e.Event), slog.String("level", e.Level)}
	add := func(k, v string) {
		if v != "" {
			out = append(out, slog.String(k, v))
		}
	}
	add("profile", e.Profile)
	add("conn_id", e.ConnID)
	add("client_ip", e.ClientIP)
	if e.ClientPort != 0 {
		out = append(out, slog.Int("client_port", e.ClientPort))
	}
	if e.TLS != nil {
		out = append(out, slog.Bool("tls", *e.TLS))
	}
	add("account", e.Account)
	add("reason", e.Reason)
	if e.Failures != 0 {
		out = append(out, slog.Int("failures", e.Failures))
	}
	add("upstream", e.Upstream)
	add("upstream_server", e.UpstreamServer)
	if e.Duration != 0 {
		out = append(out, slog.Float64("duration_ms", float64(e.Duration)/float64(time.Millisecond)))
	}
	if len(e.Data) > 0 {
		out = append(out, slog.Any("data", e.Data))
	}
	return out
}

// Logger is a Sink that writes every event as one slog record.
type Logger struct {
	Log *slog.Logger
}

// Emit logs the event at info level (high level events at warn).
func (l Logger) Emit(e Event) {
	log := l.Log
	if log == nil {
		log = slog.Default()
	}
	lvl := slog.LevelInfo
	if e.Level == LevelHigh {
		lvl = slog.LevelWarn
	}
	log.LogAttrs(context.Background(), lvl, "event", e.Attrs()...)
}

// Bool returns a pointer for Event.TLS.
func Bool(b bool) *bool { return &b }
