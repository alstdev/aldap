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
)

// Reasons of AlertEnded and of ended_access_failed.
const (
	// EndedUnavailable: the file cannot be read or written.
	EndedUnavailable = "unavailable"
	// EndedDamaged: the file has lines this store did not write.
	EndedDamaged = "damaged"
	// EndedMissing: the file was gone or older than the store.
	EndedMissing = "missing"
)

// AlertCauses lists every cause in the order the alerts are shown.
var AlertCauses = []string{AlertDirectory, AlertStoreLocked, AlertBackup, AlertLockdown, AlertAttack, AlertHeld, AlertDisk, AlertSeal, AlertEnded, AlertBreached}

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
	// ([upstream]), the profile, the kind of the attack, or the volume
	// (store, backup, events, seals).
	Object string `json:"object,omitempty"`
	// Reason says why: refused for a directory that refuses the service
	// account, the reason of store_locked or of store_backup_failed,
	// SealNotSet, SealUnavailable or SealMismatch, or EndedUnavailable,
	// EndedDamaged or EndedMissing.
	Reason string `json:"reason,omitempty"`
	// Accounts and Addresses count what an attack touches.
	Accounts  int `json:"accounts,omitempty"`
	Addresses int `json:"addresses,omitempty"`
	// FreePercent is the free space of the volume.
	FreePercent *int `json:"free_percent,omitempty"`
}

// AlertsBelowAdmin leaves out the alerts only the role admin and the scope
// admin see.
func AlertsBelowAdmin(all []Alert) []Alert {
	out := make([]Alert, 0, len(all))
	for i := range all {
		switch all[i].Cause {
		case AlertSeal, AlertEnded, AlertBreached:
		default:
			out = append(out, all[i])
		}
	}
	return out
}
