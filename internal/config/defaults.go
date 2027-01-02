package config

import (
	"runtime"
	"time"
)

// DefaultADFilter is the profile filter applied for kind = ad when none is set:
// enabled person accounts only.
const DefaultADFilter = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))"

// DefaultADPersonFilter is the profile filter for kind = ad when none is
// set and the profile keeps the disabled accounts (include_disabled):
// person accounts, enabled or not.
const DefaultADPersonFilter = "(&(objectCategory=person)(objectClass=user))"

// DefaultSigninHistoryDays is the default of privacy.signin_history_days
// (SPEC §47.6). Security logs are usually kept for a year, and so are the
// records of actions with personal data; a lower value is a weaker setting.
const DefaultSigninHistoryDays = 365

// DefaultChangeValuesDays is the default of privacy.change_values_days
// (SPEC §42.3).
const DefaultChangeValuesDays = 90

// DefaultPrivacy returns the defaults of [privacy] (SPEC §29.4).
func DefaultPrivacy() Privacy {
	return Privacy{GraceDays: 30, AnonymiseAfterDays: 1095, CopyAvailableDays: 7, BreachLogDays: 1095, PostponeMaxDays: 30, MassGuard: 20, ChangeNoticeDays: 7, SigninHistoryDays: DefaultSigninHistoryDays, ChangeValuesDays: DefaultChangeValuesDays}
}

// DefaultTrustedBrowsers returns the defaults of [trusted_browsers] (SPEC
// §39.2).
func DefaultTrustedBrowsers() TrustedBrowsers {
	return TrustedBrowsers{Portal: TrustedLearn, Console: TrustedLearn, MaxPerAccount: 5, Idle: d(2160 * time.Hour)}
}

// DefaultApprove returns the defaults of [approve] (SPEC §36.1, §36.2).
func DefaultApprove() Approve {
	return Approve{Timeout: d(30 * time.Second), UnansweredLimit: 5, DeniedLimit: 3, Pause: d(15 * time.Minute)}
}

// DefaultMigration returns the defaults of [migration] (SPEC §26.2).
func DefaultMigration() Migration { return Migration{Kind: "generic", KeepTree: true} }

// DefaultPosix returns the defaults of [directory.posix] (SPEC §29.4).
func DefaultPosix() DirectoryPosix {
	return DirectoryPosix{Enabled: true, UIDMin: 10000, GIDMin: 10000, PrimaryGroup: "users", Home: "/home/{uid}", Shell: "/bin/bash"}
}

// DefaultOwnFilter is the profile filter of server.mode = standalone when
// none is set: the users of the own directory (SPEC §25.7).
const DefaultOwnFilter = "(objectClass=inetOrgPerson)"

// EventKinds lists the SPEC §6 event types; TestEventKindsInSync
// (internal/events) keeps it equal to the enum of docs/events.schema.json.
var EventKinds = []string{
	"bind_ok", "bind_fail", "bind_blocked", "lock", "unlock", "attack_start", "attack_summary", "attack_end",
	"recon", "anomaly", "honeytoken", "search", "op_denied", "session_summary", "rate_limited", "tarpit",
	"lockdown", "upstream_down", "upstream_up", "upstream_service_bind_suspended", "stale_served", "replica_sync_failed", "replica_synced",
	"cert_expiring", "cert_renewed", "config_reload", "insecure_config", "shadow_diff", "api_call", "api_denied",
	"startup", "shutdown", "store_locked", "store_unlocked", "local_block_set", "local_block_removed",
	"sync_held", "sync_approved", "sync_rejected", "sync_expiry_warning", "store_keys_migrated", "account_held", "account_admitted",
	"store_backup_done", "store_backup_failed", "store_backup_downloaded", "privacy_seal_failed", "privacy_log_mismatch", "log_mismatch", "log_records_lost", "log_unchecked", "ended_access_repeated", "ended_access_failed", "disk_low", "disk_ok", "breached_list_updated", "breached_list_failed", "breached_list_missing", "technical_login_failed",
	"password_set", "password_changed", "password_captured", "password_removed", "password_link_created", "password_link_used", "password_link_revoked",
	"totp_enrolled", "totp_reset", "totp_merged", "self_enrolled", "totp_self_enrolled", "console_password_set", "console_password_removed",
	"app_password_set", "app_password_revoked", "password_breached", "password_must_change", "breached_passwords_found",
	"web_login_ok", "web_login_fail", "web_blocked", "web_session_ended", "browser_learned", "browser_removed", "approval_requested", "approval_decided", "approval_paused", "approval_window_opened", "approval_window_used", "approval_window_closed", "approval_refused", "system_connected", "system_disconnected", "server_request", "config_changed", "recipient_blocked", "recipient_changed", "admin_action", "admin_denied", "settings_changed",
	"dir_changed", "dir_import", "notice_published", "notice_acknowledged",
	"data_request_created", "data_request_reminder", "data_request_closed", "data_copy_prepared", "data_copy_downloaded", "data_deleted",
	"data_anonymised", "deletion_postponed", "deletion_held", "deletion_planned",
	"breach_created", "breach_updated", "breach_closed", "breach_reminder",
	"account_inactive_locked", "app_access_inactive", "account_inactive_restored", "app_access_restored",
}

// NotifyLockAliases are the [[notify.channel]].events names that select
// lock events by data.target (SPEC §3.4 lists lock_account by default).
var NotifyLockAliases = map[string]string{"lock_account": "account", "lock_ip": "ip"}

// NotifyTemplateFuncs names the functions available in notification
// templates (internal/notify); the validator parses templates with stubs
// of these names. TestTemplateFuncsInSync (internal/notify) keeps the
// list equal to the implementation.
var NotifyTemplateFuncs = []string{"get", "join", "json", "md", "html", "upper", "lower", "default"}

// ProfileTemplateFuncs names the functions available in profile templates
// (attrs.computed and honeytoken_template, internal/profile) besides the
// text/template built-ins (or, printf, …); the validator parses templates
// with stubs of these names. TestTemplateFuncsInSync (internal/profile)
// keeps the list equal to the implementation.
var ProfileTemplateFuncs = []string{"lower", "upper", "trim", "default", "first", "join", "regexReplace"}

// PersonalEvents name a person and stay in the event log and the console:
// a notification channel never lists them (SPEC §3.4, §31.9).
var PersonalEvents = []string{"password_breached", "password_must_change"}

// DefaultChannelEvents is the event list of a notification channel without an explicit one.
var DefaultChannelEvents = []string{
	"attack_start", "attack_summary", "attack_end", "lock_account",
	"upstream_down", "upstream_up", "upstream_service_bind_suspended", "cert_expiring", "honeytoken", "lockdown",
	"store_locked", "local_block_set", "sync_held", "sync_expiry_warning", "account_held", "store_backup_failed", "ended_access_repeated", "ended_access_failed", "breached_list_failed",
	"breached_passwords_found", "data_request_created", "data_request_reminder", "deletion_held", "deletion_planned",
	"breach_created", "breach_reminder", "web_session_ended", "approval_decided", "approval_paused", "config_changed",
	"totp_self_enrolled", "recipient_blocked",
}

func d(v time.Duration) Duration { return Duration(v) }

// DefaultIPCSocket is the default [server].ipc_socket of the platform; aldapctl
// dials it without reading the configuration.
func DefaultIPCSocket() string {
	if runtime.GOOS == "windows" {
		return `\\.\pipe\aldap`
	}
	return "/run/aldap/aldap.sock"
}

// Default returns the built-in defaults for every section (SPEC §3.4).
// Named tables (upstream, profile) are empty; see DefaultUpstream and DefaultProfile.
func Default() *Config {
	return &Config{
		Server: Server{
			Mode:                "proxy",
			LogLevel:            "info",
			LogFormat:           "text",
			IPCSocket:           DefaultIPCSocket(),
			ShutdownTimeout:     d(30 * time.Second),
			MaxConnections:      1024,
			DiskFreeWarnPercent: 10,
		},
		TLS: TLS{
			Mode:              "builtin-ca",
			CADir:             "/var/lib/aldap/ca",
			AutoInit:          true,
			AutoRenewBefore:   d(720 * time.Hour),
			ExpiryAlertBefore: d(336 * time.Hour),
			KeyType:           "ecdsa-p256",
			MinVersion:        "1.2",
			ClientAuth:        "none",
		},
		Store: Store{Key: StoreKey{Keyholder: Keyholder{Timeout: d(5 * time.Second)}}, Backup: StoreBackup{Every: d(24 * time.Hour), Keep: 14}},
		Directory: Directory{GuardPercent: 20, GuardMinUsers: 20, OnServiceRefusal: OnServiceRefusalStop, Local: DirectoryLocal{UniqueMail: true, MemberOf: "nested"},
			Posix: DefaultPosix()},
		Privacy:   DefaultPrivacy(),
		Trusted:   DefaultTrustedBrowsers(),
		Approve:   DefaultApprove(),
		Migration: DefaultMigration(),
		Vault: Vault{
			Hash: VaultHash{Memory: 64 << 20, Time: 3, Threads: 1, MaxParallel: 4},
			Policy: VaultPolicy{MinLength: 15, MaxLength: 128,
				ASCIIOnly: true, DenyUsername: true, DenyOrgWords: true, History: 5, BreachedRefresh: d(168 * time.Hour), ExpireWarning: d(336 * time.Hour),
				BreachedOnSignIn: BreachedOnSignInWarn},
			Link:      VaultLink{TTL: d(30 * time.Minute), MaxAttempts: 5},
			Generator: VaultGenerator{Kind: "words", Words: 4, Length: 20},
		},
		Ratelimit: Ratelimit{
			Enabled:              true,
			NegativeCacheTTL:     d(60 * time.Second),
			ConstantTimeBindFail: true,
			LockResponse:         "invalidCredentials",
			IP: IPLimits{
				MaxFailures: 100, WebMaxFailures: 20, Window: d(5 * time.Minute), LockDuration: d(15 * time.Minute),
				BindRPS: 10, BindBurst: 20, SearchRPS: 50, SearchBurst: 100,
			},
			Account:          AccountLimits{MaxFailures: 3, Window: d(10 * time.Minute), LockDuration: d(15 * time.Minute)},
			AccountTotal:     TotalLimits{MaxFailures: 10, Window: d(10 * time.Minute), LockDuration: d(15 * time.Minute)},
			AccountDirectory: DirectoryLimits{MaxFailures: 4, Window: d(35 * time.Minute), LockDuration: d(35 * time.Minute)},
			Delay:            DelayLimits{Base: d(250 * time.Millisecond), Max: d(4 * time.Second)},
			Tarpit:           Tarpit{Enabled: false, Delay: d(30 * time.Second), MaxConns: 64},
			Lockdown:         Lockdown{Auto: false},
		},
		Intrusion: Intrusion{
			SummaryInterval: d(5 * time.Minute),
			QuietPeriod:     d(15 * time.Minute),
			Spray:           Spray{Enabled: true, Window: d(10 * time.Minute), MinAccounts: 5, SamePasswordHash: true},
			Stuffing:        Stuffing{Enabled: true, Window: d(5 * time.Minute), MinPairs: 20, MinFailures: 5, MinFailurePercent: 30},
			SlowBrute:       SlowBrute{Enabled: true, Window: d(6 * time.Hour), MinFailures: 30, MaxRatePerMin: 2},
			Enumeration:     Enumeration{Enabled: true, MinAccounts: 10},
			Recon:           Detector{Enabled: true},
			Anomaly:         Anomaly{Enabled: true, LearnFor: d(24 * time.Hour)},
			Honeytoken:      Honeytoken{Enabled: true, LockDuration: d(24 * time.Hour)},
			Fingerprint:     Detector{Enabled: false},
			ClientIPMasked:  ClientIPMasked{Enabled: true, Window: d(10 * time.Minute), MinRequests: 50, MinSharePercent: 90, MinAccounts: 3, IgnoreCIDRs: []string{}},
		},
		Events: Events{
			Schema:     "aldap.event.v1",
			BufferSize: 100000,
			Stdout:     StdoutSink{Enabled: true, Format: "json"},
			File:       FileSink{Enabled: false, MaxSizeMB: 100, MaxFiles: 10, Compress: true},
			Syslog:     SyslogSink{Enabled: false, Network: "udp", Facility: "auth"},
		},
		Web: Web{
			Admin: WebAdmin{SessionIdle: d(15 * time.Minute), SessionMax: d(8 * time.Hour), StepUpAfter: d(10 * time.Minute), SessionProof: d(5 * time.Minute), PermitMax: d(time.Hour), UserFields: []string{"displayName", "mail"}},
			Portal: WebPortal{SessionIdle: d(10 * time.Minute), SessionMax: d(time.Hour), Password: PortalPasswordAldap,
				Style: PortalStyleDefault, Color: PortalColorDefault, Background: PortalBackgroundDefault, DirectoryPasswordName: PortalPasswordNameDefault},
		},
		Notify: Notify{
			Cooldown:       d(10 * time.Minute),
			DigestInterval: d(15 * time.Minute),
		},
		API: API{
			Enabled:      false,
			Listen:       "127.0.0.1:8636",
			ClientAuth:   "none",
			RateLimitRPS: 50,
			MaxStreams:   64,
			Metrics:      Metrics{Enabled: true, Public: false},
		},
		Upstreams: map[string]*Upstream{},
		Profiles:  map[string]*Profile{},
	}
}

// DefaultUpstream returns the defaults of one [upstream.<name>] table.
func DefaultUpstream() *Upstream {
	return &Upstream{
		Kind:                "ad",
		HealthInterval:      d(10 * time.Second),
		HealthCheck:         "rootdse",
		PageSize:            500,
		AuditServiceAccount: true,
		Failover:            Failover{FailThreshold: 3, RecoverThreshold: 2, PreferPrimary: true, Strategy: "primary"},
		Pool:                Pool{Size: 4, MaxIdle: d(5 * time.Minute)},
		Timeouts:            Timeouts{Connect: d(5 * time.Second), Bind: d(5 * time.Second), Search: d(30 * time.Second)},
	}
}

// DefaultProfile returns the defaults of one [profile.<name>] table.
// Transport defaults to ldaps and the filter to DefaultADFilter when the
// upstream kind is ad; both are applied in finalize when still empty.
func DefaultProfile() *Profile {
	return &Profile{
		Transport:          "ldaps",
		Mode:               "proxy",
		Auth:               "upstream",
		SecondFactor:       "none",
		ApproveMode:        ApproveAfter,
		ApproveBy:          []string{ChannelPortal},
		ApproveAhead:       d(2 * time.Minute),
		Password:           PasswordMain,
		AppPassword:        AppPasswordGenerated,
		Console:            ConsoleRead,
		RDNAttr:            "cn",
		UserBind:           UserBind{Allow: true, RequireMembership: true},
		NestedDepth:        10,
		HoneytokenInGroups: true,
		Cache:              Cache{Mode: "none", TTL: d(60 * time.Second), MaxEntries: 10000, StaleWhileDown: true, StaleMax: d(time.Hour), SyncInterval: d(5 * time.Minute), SyncJitter: 0.2},
		Limits: Limits{
			MaxResultSize: 5000, MaxFilterDepth: 20, MaxFilterLen: 4096, MaxRequestBytes: 1 << 20,
			MaxConnsPerIP: 32, IdleTimeout: d(10 * time.Minute), UpstreamParallel: 4,
		},
		Shadow:        Shadow{MaxParallel: 4, Timeout: d(10 * time.Second)},
		Record:        Record{MaxSizeMB: 100, MaxFiles: 5},
		ProxyProtocol: ProxyProtocol{TrustedCIDRs: []string{}},
	}
}

// DefaultGroup returns the defaults of one [profile.<name>.groups.<gname>] table.
func DefaultGroup() Group { return Group{ObjectClass: "groupOfNames"} }

// DefaultWebhook returns the defaults of one [[events.webhook]] table.
func DefaultWebhook() Webhook {
	return Webhook{
		BatchSize: 100, BatchInterval: d(2 * time.Second), Timeout: d(5 * time.Second),
		Retry:     Retry{Max: 5, Backoff: d(time.Second), MaxBackoff: d(60 * time.Second)},
		QueueSize: 10000, OnOverflow: "drop_oldest",
	}
}

// DefaultChannel returns the defaults of one [[notify.channel]] table.
func DefaultChannel() Channel {
	return Channel{
		Events:    append([]string(nil), DefaultChannelEvents...),
		MinLevel:  "low",
		ParseMode: "MarkdownV2",
		APIBase:   "https://api.telegram.org",
		SMTPPort:  587,
		TLSMode:   "starttls",
		Method:    "POST",
		Timeout:   d(5 * time.Second),
		Retry:     Retry{Max: 3, Backoff: d(time.Second), MaxBackoff: d(30 * time.Second)},
	}
}
