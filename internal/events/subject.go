package events

import (
	"maps"
	"slices"
)

// Subject tells what the events of a type are about (SPEC §42.1): it
// decides which roles of the admin console see them.
type Subject int

// Subjects of events.
const (
	// AboutServer: the server, its settings, the applications, the
	// administrators and the work with personal data. Only the role admin
	// sees them. A type without a subject counts as one of these.
	AboutServer Subject = iota
	// AboutPeople: the sign-ins, the locks and the accounts of people.
	// Every role sees them.
	AboutPeople
	// AboutWeakness: a weak point of a person, the password found in the
	// list of breached passwords or 2FA that ended. The role viewer does
	// not see them.
	AboutWeakness
)

// subjects is the one list of the subjects; it names every type.
var subjects = map[string]Subject{
	BindOK: AboutPeople, BindFail: AboutPeople, BindBlocked: AboutPeople, Lock: AboutPeople, Unlock: AboutPeople,
	LocalBlockSet: AboutPeople, LocalBlockRemoved: AboutPeople,
	PasswordSet: AboutPeople, PasswordChanged: AboutPeople, PasswordCaptured: AboutPeople, PasswordRemoved: AboutPeople,
	PasswordLinkCreated: AboutPeople, PasswordLinkUsed: AboutPeople, PasswordLinkRevoked: AboutPeople, PasswordMustChange: AboutPeople,
	AppPasswordSet: AboutPeople, AppPasswordRevoked: AboutPeople, SelfEnrolled: AboutPeople,
	TOTPEnrolled: AboutPeople, TOTPMerged: AboutPeople, TOTPSelfEnrolled: AboutPeople,
	AccountInactiveLocked: AboutPeople, AppAccessInactive: AboutPeople, AccountInactiveRestored: AboutPeople, AppAccessRestored: AboutPeople,
	WebLoginOK: AboutPeople, WebLoginFail: AboutPeople, WebBlocked: AboutPeople, WebSessionEnded: AboutPeople,
	BrowserLearned: AboutPeople, BrowserRemoved: AboutPeople,
	ApprovalRequested: AboutPeople, ApprovalDecided: AboutPeople, ApprovalPaused: AboutPeople, ApprovalRefused: AboutPeople,
	ApprovalWindowOpened: AboutPeople, ApprovalWindowUsed: AboutPeople, ApprovalWindowClosed: AboutPeople,
	SystemConnected: AboutPeople, SystemDisconnected: AboutPeople, DirChanged: AboutPeople,

	PasswordBreached: AboutWeakness, TOTPReset: AboutWeakness,

	AttackStart: AboutServer, AttackSummary: AboutServer, AttackEnd: AboutServer, Recon: AboutServer, Anomaly: AboutServer, Honeytoken: AboutServer,
	Search: AboutServer, OpDenied: AboutServer, SessionSummary: AboutServer, RateLimited: AboutServer, Tarpit: AboutServer, Lockdown: AboutServer,
	UpstreamDown: AboutServer, UpstreamUp: AboutServer, UpstreamServiceBindSuspended: AboutServer, StaleServed: AboutServer,
	ReplicaSyncFailed: AboutServer, ReplicaSynced: AboutServer, CertExpiring: AboutServer, CertRenewed: AboutServer,
	ConfigReload: AboutServer, InsecureConfig: AboutServer, ShadowDiff: AboutServer, APICall: AboutServer, APIDenied: AboutServer, Startup: AboutServer, Shutdown: AboutServer,
	StoreLocked: AboutServer, StoreUnlocked: AboutServer, StoreKeysMigrated: AboutServer, StoreBackupDone: AboutServer, StoreBackupFailed: AboutServer,
	StoreBackupDownloaded: AboutServer, PrivacySealFailed: AboutServer, PrivacyLogMismatch: AboutServer, LogMismatch: AboutServer, LogRecordsLost: AboutServer, LogUnchecked: AboutServer, EndedAccessRepeated: AboutServer, EndedAccessFailed: AboutServer,
	DiskLow: AboutServer, DiskOK: AboutServer,
	AccountHeld: AboutServer, AccountAdmitted: AboutServer,
	SyncHeld: AboutServer, SyncApproved: AboutServer, SyncRejected: AboutServer, SyncExpiryWarning: AboutServer,
	BreachedListUpdated: AboutServer, BreachedListFailed: AboutServer, BreachedListMissing: AboutServer, BreachedPasswordsFound: AboutServer,
	TechnicalLoginFailed: AboutServer,
	ConsolePasswordSet:   AboutServer, ConsolePasswordRemoved: AboutServer, ServerRequest: AboutServer, ConfigChanged: AboutServer,
	RecipientBlocked: AboutServer, RecipientChanged: AboutServer,
	AdminAction: AboutServer, AdminDenied: AboutServer, SettingsChanged: AboutServer, DirImport: AboutServer,
	NoticePublished: AboutServer, NoticeAcknowledged: AboutServer,
	DataRequestCreated: AboutServer, DataRequestReminder: AboutServer, DataRequestClosed: AboutServer, DataCopyPrepared: AboutServer,
	DataCopyDownloaded: AboutServer, DataDeleted: AboutServer, DataAnonymised: AboutServer,
	DeletionPostponed: AboutServer, DeletionHeld: AboutServer, DeletionPlanned: AboutServer,
	BreachCreated: AboutServer, BreachUpdated: AboutServer, BreachClosed: AboutServer, BreachReminder: AboutServer,
}

// Kinds are the types of events, in the order of the alphabet.
func Kinds() []string { return slices.Sorted(maps.Keys(subjects)) }

// KnownKind reports a type of event.
func KnownKind(kind string) bool { _, ok := subjects[kind]; return ok }

// SubjectOf returns the subject of a type; known is false for a type the
// list does not name, which then counts as one about the server.
func SubjectOf(kind string) (s Subject, known bool) {
	s, known = subjects[kind]
	return s, known
}
