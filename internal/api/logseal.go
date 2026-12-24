package api

// This file: the check of the log of actions with personal data and the
// state of its seals (SPEC §42.4).

import (
	"context"
	"net/http"
	"time"
)

// States of the seals and Reasons of AlertSeal.
const (
	// SealNotSet: privacy.seal_dir is empty.
	SealNotSet = "not_set"
	// SealUnavailable: the directory cannot be read or written.
	SealUnavailable = "unavailable"
	// SealMismatch: the last check found a record that does not match.
	SealMismatch = "mismatch"
)

// The logs a mismatch is in.
const (
	// LogOfActions is the log of actions with personal data.
	LogOfActions = "actions"
	// LogOfDirectory is the history of the own directory, a part of it.
	LogOfDirectory = "directory"
	// LogOfSeals is the file of the seals.
	LogOfSeals = "seals"
)

// LogMismatch is the first record of a log that does not match.
type LogMismatch struct {
	Log string `json:"log"`
	// Reason is changed, missing, extra, seal, short, early, damaged, gone
	// or unreadable (docs/privacy.md).
	Reason string `json:"reason"`
	// Number is the number of the record; with To the record is one of
	// Number to To.
	Number uint64 `json:"number,omitempty"`
	To     uint64 `json:"to,omitempty"`
	// Time and Action are those of the record, Account the person it is
	// about; empty when they are not known.
	Time    *time.Time `json:"time,omitempty"`
	Action  string     `json:"action,omitempty"`
	Account string     `json:"account,omitempty"`
	// Seal is the day of the seal that does not match.
	Seal string `json:"seal,omitempty"`
}

// LogCheck is a check of the log.
type LogCheck struct {
	Checked time.Time `json:"checked"`
	OK      bool      `json:"ok"`
	// Entries counts the entries of the log, Removed those deleted with an
	// account that had no others, History the records of the history of the
	// own directory.
	Entries int `json:"entries"`
	Removed int `json:"removed,omitempty"`
	History int `json:"history,omitempty"`
	// Seals is not_set or unavailable when the log was not compared with
	// the seals; SealDays counts them and LastSeal is the day of the last.
	Seals    string `json:"seals,omitempty"`
	SealDays int    `json:"seal_days,omitempty"`
	LastSeal string `json:"last_seal,omitempty"`
	// Mismatches holds at most one mismatch of each log.
	Mismatches []LogMismatch `json:"mismatches"`
}

// LogSeals is the state of the seals.
type LogSeals struct {
	// State is empty while the seal of the day is written, else not_set or
	// unavailable.
	State string `json:"state,omitempty"`
	// Last is the day of the last seal.
	Last string `json:"last,omitempty"`
	// Check is the last check; nil before the first one.
	Check *LogCheck `json:"check,omitempty"`
}

// LogVerifier checks the log of actions with personal data.
type LogVerifier interface {
	PrivacyLogState(ctx context.Context) (LogSeals, error)
	VerifyPrivacyLog(ctx context.Context) (LogCheck, error)
}

// handleLogSeals returns the state of the seals and the last check.
func (s *Server) handleLogSeals(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	out, err := v.PrivacyLogState(r.Context())
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// handleLogVerify checks the log now.
func (s *Server) handleLogVerify(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.vault(w)
	if !ok {
		return
	}
	out, err := v.VerifyPrivacyLog(r.Context())
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
