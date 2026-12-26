package core

import (
	"context"
	"net/http"
	"time"
)

// States of the seals of the logs and the Reasons of AlertSeal (SPEC §42.4,
// §43.6).
const (
	SealNotSet      = "not_set"
	SealUnavailable = "unavailable"
	SealMismatch    = "mismatch"
	SealLost        = "lost"
	SealUnchecked   = "unchecked"
)

// LogMismatch is the first record of a log that does not match: Log is
// actions, directory, signin_history, values, card_values, events or seals. Seal
// is the time of a seal in RFC 3339, or the day of an old one.
type LogMismatch struct {
	Log     string     `json:"log"`
	Reason  string     `json:"reason"`
	Number  uint64     `json:"number"`
	To      uint64     `json:"to"`
	Time    *time.Time `json:"time"`
	Action  string     `json:"action"`
	Account string     `json:"account"`
	Seal    string     `json:"seal"`
}

// LogChecked is what a check read of one log.
type LogChecked struct {
	Log        string `json:"log"`
	Records    int    `json:"records"`
	Unfinished int    `json:"unfinished"`
	Lost       uint64 `json:"lost"`
	// Noted counts the records changed or deleted with a person since they
	// were written, NotedAt is the time of the last such change.
	Noted   int        `json:"noted"`
	NotedAt *time.Time `json:"noted_at"`
}

// LogCheck is a check of the logs.
type LogCheck struct {
	Checked    time.Time     `json:"checked"`
	OK         bool          `json:"ok"`
	Logs       []LogChecked  `json:"logs"`
	Unchecked  []string      `json:"unchecked"`
	Entries    int           `json:"entries"`
	Removed    int           `json:"removed"`
	History    int           `json:"history"`
	Seals      string        `json:"seals"`
	SealDays   int           `json:"seal_days"`
	LastSeal   string        `json:"last_seal"`
	Mismatches []LogMismatch `json:"mismatches"`
}

// LogSeals is the state of the seals with the last check.
type LogSeals struct {
	State string    `json:"state"`
	Last  string    `json:"last"`
	Check *LogCheck `json:"check"`
}

// AdminLogSeals returns the state of the seals of the logs.
func (c *Client) AdminLogSeals(ctx context.Context, who Caller) (LogSeals, error) {
	var out LogSeals
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"log-check", nil, &out)
}

// AdminVerifyLog checks the logs against their chains and seals now; it may
// take up to ImportTimeout.
func (c *Client) AdminVerifyLog(ctx context.Context, who Caller) (LogCheck, error) {
	var out LogCheck
	return out, c.sendJSON(ctx, c.long, who, http.MethodPost, adminPrefix+"log-check", struct{}{}, &out)
}
