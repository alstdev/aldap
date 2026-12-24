package core

import (
	"context"
	"net/http"
	"time"
)

// States of the seals of the log of actions with personal data and the
// Reasons of AlertSeal (SPEC §42.4).
const (
	SealNotSet      = "not_set"
	SealUnavailable = "unavailable"
	SealMismatch    = "mismatch"
)

// LogMismatch is the first record of a log that does not match: Log is
// actions, directory or seals.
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

// LogCheck is a check of the log.
type LogCheck struct {
	Checked    time.Time     `json:"checked"`
	OK         bool          `json:"ok"`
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

// AdminLogSeals returns the state of the seals of the log.
func (c *Client) AdminLogSeals(ctx context.Context, who Caller) (LogSeals, error) {
	var out LogSeals
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"log-check", nil, &out)
}

// AdminVerifyLog checks the log against its chain and its seals now.
func (c *Client) AdminVerifyLog(ctx context.Context, who Caller) (LogCheck, error) {
	var out LogCheck
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"log-check", struct{}{}, &out)
}
