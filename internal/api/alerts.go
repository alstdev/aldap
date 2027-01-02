package api

// This file: the alerts of /v1/status and of the console (SPEC §42.2).

import "time"

// Causes of an alert.
const (
	AlertDirectory   = "directory_down"
	AlertStoreLocked = "store_locked"
	AlertBackup      = "backup_failed"
	AlertLockdown    = "lockdown"
	AlertAttack      = "attack"
	AlertHeld        = "sync_held"
	AlertDisk        = "disk_low"
	// AlertSeal is for the role admin only (SPEC §42.4).
	AlertSeal = "log_seal"
	// AlertEnded is for the role admin only (SPEC §42.12).
	AlertEnded = "ended_access"
	// AlertBreached is for the role admin only (SPEC §31.8).
	AlertBreached = "breached_list"
	// AlertTechnical: wrong passwords of the technical login of an
	// application from an address it signs in from (SPEC §43.7).
	AlertTechnical = "technical_login"
	// AlertProxy: a web container names a reverse proxy as the browser of
	// its people (SPEC §20.3).
	AlertProxy = "proxy_address"
	// AlertRecords: records of accounts that nobody can be given (SPEC
	// §16.1). For the role admin only.
	AlertRecords = "account_records"
	// AlertNames: names of the own directory an administrator has to look at
	// (SPEC §25.2, §21.1). For the role admin only.
	AlertNames = "directory_names"
	// AlertTerms: open data requests or data breaches whose term is near or
	// over (SPEC §27.4, §27.10). For the role admin only.
	AlertTerms = "privacy_term"
	// AlertRecipients: recipients of data of people that get none, because
	// their settings do not say where they keep it (SPEC §47.5). For the role
	// admin only.
	AlertRecipients = "recipients_closed"
)

// Reasons of AlertTerms.
const (
	TermsRequests = "requests"
	TermsBreaches = "breaches"
)

// Reasons of AlertNames.
const (
	// NamesNoRoleGroup: the own directory has no group with the DN of a role
	// group of [web.admin], so nobody has the role.
	NamesNoRoleGroup = "no_role_group"
	// NamesLookAlike: units, groups or mail addresses hold letters LDAP
	// reads as others.
	NamesLookAlike = "look_alike"
)

// Reasons of AlertRecords.
const (
	// RecordsTwoDirectories: the same record key stands in two directories or
	// twice in one, so none of these people signs in.
	RecordsTwoDirectories = "two_directories"
	// RecordsNoKey: accounts of a copy have no identifier the service account
	// can read, so they do not sign in.
	RecordsNoKey = "no_key"
	// RecordsNameHeld: accounts have a name that belonged to another entry and
	// wait until an administrator decides whether it is the same person (SPEC
	// §50.3).
	RecordsNameHeld = "name_held"
	// RecordsAdmins: the selection of administrators was read in part, so the
	// roles are taken away and the rest waits (SPEC §50.2, rule 8).
	RecordsAdmins = "admins_partial"
	// RecordsCopyLoss: the first copy for other settings of an application or
	// a directory lacks many accounts of the copy before (SPEC §17.3).
	RecordsCopyLoss = "copy_loss"
)

// Reasons of AlertEnded and of ended_access_failed.
const (
	// EndedUnavailable: the file cannot be read or written.
	EndedUnavailable = "unavailable"
	// EndedDamaged: the file has lines this store did not write.
	EndedDamaged = "damaged"
	// EndedMissing: the file was gone.
	EndedMissing = "missing"
	// EndedOther: the file was another one than the store knows, put back or
	// replaced: all of it was repeated.
	EndedOther = "other"
)

// AlertCauses lists every cause in the order the alerts are shown.
var AlertCauses = []string{AlertDirectory, AlertStoreLocked, AlertRecipients, AlertBackup, AlertLockdown, AlertAttack, AlertHeld, AlertDisk, AlertSeal, AlertEnded, AlertBreached, AlertTechnical, AlertProxy, AlertRecords, AlertNames, AlertTerms}

// Reasons of AlertBackup besides those of store_backup_failed.
const (
	// BackupStale: the scheduled copies are late.
	BackupStale = "stale"
	// BackupAhead: a copy is named with a time after the clock.
	BackupAhead = "ahead"
)

// Alert is a state in which the server cannot work as it should or is
// under attack. It lasts while its cause does and leaves no history.
type Alert struct {
	Cause string    `json:"cause"`
	Since time.Time `json:"since"`
	// Object is what the alert is about: the name of the directory
	// ([upstream]), the profile, the kind of the attack, the volume (store,
	// backup, events, seals), the web application (portal, admin), or the
	// directories of AlertRecords, or the DN of the group and the names of
	// AlertNames, or the earliest term of AlertTerms: a date of requests, a
	// time of breaches (RFC 3339).
	Object string `json:"object,omitempty"`
	// Names are accounts of RecordsTwoDirectories or recipients of
	// AlertRecipients, the first of them.
	Names []string `json:"names,omitempty"`
	// Reason says why: refused for a directory that refuses the service
	// account, the reason of store_locked or of store_backup_failed,
	// SealNotSet, SealUnavailable or SealMismatch, or EndedUnavailable,
	// EndedDamaged, EndedMissing or EndedOther, or
	// RecordsTwoDirectories or RecordsNoKey, or
	// NamesNoRoleGroup or NamesLookAlike, or TermsRequests or TermsBreaches.
	Reason string `json:"reason,omitempty"`
	// Accounts and Addresses count what an attack touches; Accounts is also
	// the number of the accounts of AlertRecords (of RecordsTwoDirectories
	// the number of the keys), of the names of NamesLookAlike, of
	// the requests or breaches of AlertTerms and of the recipients of
	// AlertRecipients.
	Accounts  int `json:"accounts,omitempty"`
	Addresses int `json:"addresses,omitempty"`
	// Address is the address the wrong passwords of a technical login come
	// from, or the one of the proxy; Failures is the number of those
	// passwords.
	Address  string `json:"address,omitempty"`
	Failures int    `json:"failures,omitempty"`
	// FreePercent is the free space of the volume.
	FreePercent *int `json:"free_percent,omitempty"`
}

// AlertsBelowAdmin leaves out the alerts only the role admin and the scope
// admin see.
func AlertsBelowAdmin(all []Alert) []Alert {
	out := make([]Alert, 0, len(all))
	for i := range all {
		switch all[i].Cause {
		case AlertSeal, AlertEnded, AlertBreached, AlertTechnical, AlertProxy, AlertRecords, AlertNames, AlertTerms, AlertRecipients:
		default:
			out = append(out, all[i])
		}
	}
	return out
}
