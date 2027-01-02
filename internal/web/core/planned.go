package core

import (
	"context"
	"net/http"
	"time"
)

// Causes, steps and rules of the planned deletion (SPEC §27.5).
const (
	CauseAccess = "access"
	CauseMarked = "marked"

	StepSecrets   = "secrets"
	StepAnonymise = "anonymise"

	RuleGrace     = "grace_days"
	RuleAnonymise = "anonymise_after_days"
)

// PostponeReasonMaxLen bounds the reason of a postponement, in
// characters.
const PostponeReasonMaxLen = 1000

// Postponement is a step put off by an administrator.
type Postponement struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// Planned is the next step of the planned deletion of one account.
type Planned struct {
	// ID is the key of the account the actions name.
	ID      string `json:"id"`
	Account string `json:"account,omitempty"`
	Name    string `json:"name,omitempty"`
	DirID   string `json:"dir_id,omitempty"`
	Cause   string `json:"cause"`
	// Since is when the access was closed or the user marked.
	Since time.Time `json:"since"`
	Step  string    `json:"step"`
	// Days is the term the step follows; Rule names it.
	Days int    `json:"days"`
	Rule string `json:"rule"`
	// Due is when the term ends; At is the pass that runs the step.
	Due time.Time `json:"due"`
	At  time.Time `json:"at"`
	// Waits: the directory does not tell whether the account is gone.
	Waits     bool          `json:"waits,omitempty"`
	Postponed *Postponement `json:"postponed,omitempty"`
}

// HeldDeletion is a pass of deletion that waits for a confirmation.
type HeldDeletion struct {
	Count int       `json:"count"`
	Token string    `json:"token"`
	At    time.Time `json:"at"`
	Items []Planned `json:"items"`
}

// PlannedView is the planned deletion of the next 7 days, a held pass
// and the bounds of the actions.
type PlannedView struct {
	Items       []Planned     `json:"items"`
	Held        *HeldDeletion `json:"held,omitempty"`
	Next        time.Time     `json:"next"`
	PostponeMax int           `json:"postpone_max_days"`
	MassGuard   int           `json:"mass_guard"`
}

// HeldResult reports a confirmed pass.
type HeldResult struct {
	Secrets    int `json:"secrets"`
	Anonymised int `json:"anonymised"`
	Skipped    int `json:"skipped"`
}

// AdminPlanned returns the planned deletion.
func (c *Client) AdminPlanned(ctx context.Context, who Caller) (PlannedView, error) {
	var out PlannedView
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/planned", nil, &out)
}

// AdminPostpone puts off the next step of the account id by days with a
// reason. ErrNotFound: no step is planned for it; ErrInvalid: the days or
// the reason are wrong.
func (c *Client) AdminPostpone(ctx context.Context, who Caller, id string, days int, reason string) (Planned, error) {
	in := struct {
		Days   int    `json:"days"`
		Reason string `json:"reason"`
	}{days, reason}
	var out Planned
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/planned/"+seg(id)+"/postpone", in, &out)
}

// AdminConfirmHeld runs the held pass shown with token; it needs a 2FA
// code. ErrCode: the code was not accepted; ErrConflict: the list changed
// or ran since it was shown.
func (c *Client) AdminConfirmHeld(ctx context.Context, who Caller, token, code string) (HeldResult, error) {
	in := struct {
		Token string `json:"token"`
		Code  string `json:"code"`
	}{token, code}
	var out HeldResult
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/planned/held/confirm", in, &out)
}
