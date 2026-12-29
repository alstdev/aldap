package api

// This file: the check of the logs and the state of their seals (SPEC §42.4,
// §43.6). Without a store the file of events is the only log.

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
	// SealLost: records of a log were never written; Object names the log.
	SealLost = "lost"
	// SealUnchecked: the last check could not read a log; Object names it.
	SealUnchecked = "unchecked"
)

// The logs of a check.
const (
	// LogOfActions is the log of actions with personal data.
	LogOfActions = "actions"
	// LogOfDirectory is the history of the own directory, a part of it.
	LogOfDirectory = "directory"
	// LogOfSignins is the sign-in history of the store.
	LogOfSignins = "signin_history"
	// LogOfValues is the log of values of the settings, LogOfCardValues
	// that of the people of the own directory.
	LogOfValues     = "values"
	LogOfCardValues = "card_values"
	// LogOfEvents is the file of [events.file].
	LogOfEvents = "events"
	// LogOfSeals is the file of the seals.
	LogOfSeals = "seals"
)

// LogMismatch is the first record of a log that does not match.
type LogMismatch struct {
	Log string `json:"log"`
	// Reason is changed, missing, extra, seal, short, early, damaged,
	// ahead, gone or unreadable (docs/privacy.md).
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
	// Seal is the time of the seal that does not match, RFC 3339 in UTC, or
	// the day of a seal of a former version.
	Seal string `json:"seal,omitempty"`
}

// LogChecked is what a check read of one log.
type LogChecked struct {
	Log     string `json:"log"`
	Records int    `json:"records"`
	// Unfinished counts the records that still change and get their link
	// later: the successful sign-ins and the joined refusals of the current
	// hour.
	Unfinished int `json:"unfinished,omitempty"`
	// Lost counts the records the log says were never written.
	Lost uint64 `json:"lost,omitempty"`
	// Noted counts the records that match only by a note of the log: the
	// names were taken out, the record went with its person or moved to
	// another account key. NotedAt is when the last of these notes was
	// written.
	Noted   int        `json:"noted,omitempty"`
	NotedAt *time.Time `json:"noted_at,omitempty"`
}

// LogCheck is a check of the logs.
type LogCheck struct {
	Checked time.Time `json:"checked"`
	// OK tells that every log was read and matches.
	OK bool `json:"ok"`
	// Logs are the logs that were read.
	Logs []LogChecked `json:"logs"`
	// Entries counts the entries of the log of actions, Removed those
	// deleted with an account that had no others, History the records of
	// the history of the own directory.
	Entries int `json:"entries"`
	Removed int `json:"removed,omitempty"`
	History int `json:"history,omitempty"`
	// Seals is not_set or unavailable when the logs were not compared with
	// the seals; SealDays counts them and LastSeal is the time of the last,
	// written like LogMismatch.Seal.
	Seals    string `json:"seals,omitempty"`
	SealDays int    `json:"seal_days,omitempty"`
	LastSeal string `json:"last_seal,omitempty"`
	// Unchecked are the logs that could not be read, so nothing is known of
	// them.
	Unchecked []string `json:"unchecked,omitempty"`
	// Mismatches holds at most one mismatch of each log.
	Mismatches []LogMismatch `json:"mismatches"`
}

// LogSeals is the state of the seals.
type LogSeals struct {
	// State is empty while the seals are written, else not_set or
	// unavailable.
	State string `json:"state,omitempty"`
	// Last is the time of the last seal, written like LogMismatch.Seal.
	Last string `json:"last,omitempty"`
	// Check is the last check; nil before the first one.
	Check *LogCheck `json:"check,omitempty"`
}

// LogVerifier checks the logs. ErrNoStore: there is none, neither a store
// nor a file of events.
type LogVerifier interface {
	PrivacyLogState(ctx context.Context) (LogSeals, error)
	VerifyPrivacyLog(ctx context.Context) (LogCheck, error)
}

// handleLogSeals returns the state of the seals and the last check.
func (s *Server) handleLogSeals(w http.ResponseWriter, r *http.Request, _ *call) {
	v, ok := s.logs(w)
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

// VerifyTimeout bounds a check of the logs a client waits for: it reads
// every record.
const VerifyTimeout = 10 * time.Minute

// logs is the check of the logs; a server without it has none.
func (s *Server) logs(w http.ResponseWriter) (LogVerifier, bool) {
	if s.o.Logs == nil {
		vaultError(w, ErrNoStore)
		return nil, false
	}
	return s.o.Logs, true
}

// handleLogVerify checks the logs now.
func (s *Server) handleLogVerify(w http.ResponseWriter, r *http.Request, c *call) {
	v, ok := s.logs(w)
	if !ok {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(VerifyTimeout)) //nolint:errcheck // without it the listener deadline applies
	out, err := v.VerifyPrivacyLog(r.Context())
	if !s.stillOpens(w, r, c) {
		return
	}
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
