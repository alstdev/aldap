package notify

import (
	"fmt"
	"strings"

	"aldap/internal/events"
)

// This file: what makes two events of one type the same incident, so that
// the cooldown (SPEC §3.4) holds the second one back. Every type of event is
// decided here (TestStage38f_EveryEventHasAKey).

// subject tells the incidents of one type of event apart. Its key is the
// profile, the address of the client, the account, the reason and the
// upstream of the event with the named values of data.
type subject struct {
	// each: every event is an incident of its own, the cooldown never holds
	// it back. So are the events the core sends once: a reminder that is
	// held back would never come.
	each bool
	data []string
	// alone: the values of data are the whole key. There ofProfile,
	// ofUpstream and ofClient name what the event says outside of data.
	alone bool
}

// Values of an event outside of data, for only.
const (
	ofProfile  = ".profile"
	ofUpstream = ".upstream"
	ofClient   = ".client_ip"
)

var (
	plain = subject{}
	each  = subject{each: true}
)

// by is a subject with values of data beside the common part of the key.
func by(names ...string) subject { return subject{data: names} }

// only is a subject whose key is the values of data alone.
func only(names ...string) subject { return subject{data: names, alone: true} }

var subjects = map[string]subject{
	events.BindOK: plain, events.BindFail: plain, events.BindBlocked: plain,
	events.Search: plain, events.SessionSummary: plain, events.ShadowDiff: plain, events.StaleServed: plain,
	events.OpDenied: by("op", "reason"), events.Recon: by("signature"), events.Anomaly: by("reason"),
	events.RateLimited: by("target", "key"), events.Tarpit: plain,
	// A lock of one application and a lock everywhere are two incidents
	// (SPEC §38.3).
	events.Lock:   only("target", "key", "scope", "profile"),
	events.Unlock: only("target", "key", "scope", "profile"),
	// The kind stands in for a missing identifier (attackID).
	events.AttackStart: only("attack_id", "kind"), events.AttackSummary: only("attack_id", "kind"), events.AttackEnd: only("attack_id", "kind"),
	events.Honeytoken: only("account", ofClient), events.Lockdown: only("state"),

	events.UpstreamDown: only(ofUpstream, "server"), events.UpstreamUp: only(ofUpstream, "server"), events.UpstreamServiceBindSuspended: by("server"),
	events.ReplicaSynced: plain, events.ReplicaSyncFailed: plain,
	events.AccountHeld: by("upstream", "reason"), events.AccountAdmitted: plain,
	events.SyncHeld: by("profile"), events.SyncApproved: by("profile"), events.SyncRejected: by("profile"), events.SyncExpiryWarning: by("profile"),
	events.CertExpiring: only(ofProfile, "subject"), events.CertRenewed: only(ofProfile, "subject"),

	events.Startup: plain, events.Shutdown: plain, events.ConfigReload: by("ok"), events.InsecureConfig: by("what", "key"),
	events.APICall: by("method", "path"), events.APIDenied: by("reason", "token_name"),
	events.DiskLow: only("volume"), events.DiskOK: only("volume"),

	events.StoreLocked: by("reason"), events.StoreUnlocked: by("reason"), events.StoreKeysMigrated: by("upstream"),
	events.StoreBackupDone: by("file"), events.StoreBackupFailed: by("reason"), events.StoreBackupDownloaded: by("by"),
	events.LocalBlockSet: by("until"), events.LocalBlockRemoved: plain,
	events.PrivacySealFailed: by("reason"), events.PrivacyLogMismatch: by("log", "reason"), events.LogMismatch: by("log", "reason"), events.LogRecordsLost: by("log"), events.LogUnchecked: by("log"),
	events.EndedAccessRepeated: each, events.EndedAccessFailed: by("reason"),
	events.BreachedListUpdated: by("source_host"), events.BreachedListFailed: by("source_host", "reason"), events.BreachedListMissing: plain,
	events.TechnicalLoginFailed: by("profile"),

	events.PasswordSet: by("via"), events.PasswordChanged: by("via"), events.PasswordCaptured: by("via"), events.PasswordRemoved: plain,
	events.PasswordLinkCreated: by("purpose"), events.PasswordLinkUsed: by("purpose"), events.PasswordLinkRevoked: by("purpose", "reason"),
	events.TOTPEnrolled: by("origin"), events.TOTPReset: by("origin"), events.TOTPMerged: plain, events.SelfEnrolled: by("profile"), events.TOTPSelfEnrolled: by("profile"),
	events.ConsolePasswordSet: plain, events.ConsolePasswordRemoved: by("reason"),
	events.AppPasswordSet: by("kind"), events.AppPasswordRevoked: plain,
	events.PasswordBreached: by("kind"), events.PasswordMustChange: by("kind", "cause"),
	// The core sends at most one an hour after the first: each one counts
	// new passwords, none repeats another.
	events.BreachedPasswordsFound: each,

	events.WebLoginOK: by("app", "kind"), events.WebLoginFail: by("app", "kind"), events.WebBlocked: by("app", "target", "key"), events.WebSessionEnded: by("app", "kind"),
	events.BrowserLearned: by("place"), events.BrowserRemoved: by("place"),
	events.ApprovalRequested: plain, events.ApprovalDecided: by("decision"), events.ApprovalPaused: by("until"),
	events.ApprovalWindowOpened: plain, events.ApprovalWindowUsed: plain, events.ApprovalWindowClosed: by("reason"), events.ApprovalRefused: by("by", "cause"),
	events.SystemConnected: by("system"), events.SystemDisconnected: by("system", "reason"),

	// What an administrator changes. A change held back would hide itself
	// behind the one before it.
	events.ConfigChanged: each, events.SettingsChanged: each, events.ServerRequest: each,
	events.RecipientBlocked: only("kind", "name", "reason"), events.RecipientChanged: each,
	events.AdminAction: by("action", "target", "by"), events.AdminDenied: by("action", "by"),
	events.DirChanged: by("kind", "action", "target"), events.DirImport: each,
	events.NoticePublished: each, events.NoticeAcknowledged: plain,

	// The terms of the law: each request and each breach is told of, and
	// its reminder comes once.
	events.DataRequestCreated: each, events.DataRequestReminder: each, events.DataRequestClosed: each,
	events.BreachCreated: each, events.BreachUpdated: by("id"), events.BreachClosed: each, events.BreachReminder: each,
	events.DataCopyPrepared: by("account"), events.DataCopyDownloaded: by("account"),
	events.DataDeleted: by("kind", "rule"), events.DataAnonymised: by("kind", "rule"),
	events.DeletionPostponed: by("account", "until"), events.DeletionHeld: by("count"), events.DeletionPlanned: by("at"),

	events.AccountInactiveLocked: plain, events.AppAccessInactive: plain, events.AccountInactiveRestored: plain, events.AppAccessRestored: plain,
}

// cooldownKey is the "key" of SPEC §3.4 cooldown (channel, event type, key):
// what makes two records of one type the same incident. ok is false for an
// event that is always an incident of its own.
func cooldownKey(r events.Record) (key string, ok bool) {
	s := subjects[r.Event]
	if s.each {
		return "", false
	}
	var parts []string
	if !s.alone {
		parts = append(parts, r.Profile, r.ClientIP, r.Account, r.AccountHash, r.Reason, r.Upstream)
	}
	for _, name := range s.data {
		v := ""
		switch name {
		case ofProfile:
			v = r.Profile
		case ofUpstream:
			v = r.Upstream
		case ofClient:
			v = r.ClientIP
		default:
			if x, has := r.Data[name]; has && x != nil {
				v = fmt.Sprint(x)
			}
		}
		parts = append(parts, v)
	}
	return strings.Join(parts, "\x00"), true
}
