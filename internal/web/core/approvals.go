package core

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Answers of a person to a request to confirm a sign-in.
const (
	AnswerApprove = "approve"
	AnswerDeny    = "deny"
	AnswerNotMe   = "not_me"
)

// PortalApproval is a request to confirm a sign-in, as the person sees it.
type PortalApproval struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	ClientIP  string    `json:"client_ip"`
	Requested time.Time `json:"requested"`
	Expires   time.Time `json:"expires"`
	// Elsewhere: this page may not answer it; Systems are the systems where
	// the person can.
	Elsewhere bool     `json:"elsewhere,omitempty"`
	Systems   []string `json:"systems,omitempty"`
}

// PortalApprovals are the requests of the person that wait.
type PortalApprovals struct {
	// Coded: the session passed the 2FA code, so it may answer; without
	// it Requests is empty.
	Coded bool `json:"coded"`
	// Asks: an application asks the person at every sign-in.
	Asks     bool             `json:"asks"`
	Requests []PortalApproval `json:"requests"`
	// PausedUntil is the end of a pause of the approvals; nil without one.
	PausedUntil *time.Time `json:"paused_until,omitempty"`
	// Windows are the applications the person opens sign-in to ahead;
	// SignIns the sign-ins to them of the last day, newest first.
	Windows []PortalWindow `json:"windows"`
	SignIns []PortalSignIn `json:"sign_ins"`
}

// PortalWindow is an application the person opens sign-in to ahead.
type PortalWindow struct {
	App   string `json:"app"`
	Title string `json:"title"`
	// OpenForS is for how long, in seconds, sign-in opens; OpenUntil its
	// end while it is open.
	OpenForS  int64      `json:"open_for_s"`
	OpenUntil *time.Time `json:"open_until,omitempty"`
	// Elsewhere and Systems as PortalApproval; an open window closes here
	// all the same.
	Elsewhere bool     `json:"elsewhere,omitempty"`
	Systems   []string `json:"systems,omitempty"`
}

// PortalSignIn is a sign-in to such an application; repeats from the same
// address are one.
type PortalSignIn struct {
	ID       string    `json:"id"`
	Title    string    `json:"title"`
	ClientIP string    `json:"client_ip"`
	At       time.Time `json:"at"`
	Count    int       `json:"count"`
	// Refused: sign-in was not open.
	Refused bool `json:"refused"`
}

// PortalApprovals lists the requests of the person to confirm a sign-in.
// ErrNotFound: no application of the person asks for approval.
func (c *Client) PortalApprovals(ctx context.Context, who Caller) (PortalApprovals, error) {
	var out PortalApprovals
	return out, c.do(ctx, who, http.MethodGet, portalPrefix+"approvals", nil, &out)
}

// PortalAnswer answers the request id. ErrApprovalGone: it does not wait
// any more; ErrNoCode: the session may not answer; the refusals of
// the signature as PortalAppGenerate.
func (c *Client) PortalAnswer(ctx context.Context, who Caller, id, answer string, sign ActionProof) error {
	in := struct {
		ID     string `json:"id"`
		Answer string `json:"answer"`
		ActionProof
	}{id, answer, sign}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"approvals/answer", in, nil)
}

// PortalWindowSet opens or closes sign-in to the application app ahead.
// ErrApprovalsPaused: not while the approvals are paused; ErrApprovalGone:
// nothing to close; the other refusals as PortalAnswer.
func (c *Client) PortalWindowSet(ctx context.Context, who Caller, app string, open bool, sign ActionProof) error {
	in := struct {
		App  string `json:"app"`
		Open bool   `json:"open"`
		ActionProof
	}{app, open, sign}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"approvals/window", in, nil)
}

// PortalDisown tells that the listed sign-in id was not of the person: the
// sign-in to its application closes. The refusals as PortalAnswer.
func (c *Client) PortalDisown(ctx context.Context, who Caller, id string, sign ActionProof) error {
	in := struct {
		ID string `json:"id"`
		ActionProof
	}{id, sign}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"approvals/not-me", in, nil)
}

// Approval is a request to confirm a sign-in, as an administrator sees it.
type Approval struct {
	ID        string    `json:"id"`
	Account   string    `json:"account"`
	Profile   string    `json:"profile"`
	ClientIP  string    `json:"client_ip"`
	Requested time.Time `json:"requested"`
	Expires   time.Time `json:"expires"`
}

// Approvals lists the requests of people that wait.
func (c *Client) Approvals(ctx context.Context, who Caller) ([]Approval, error) {
	var out []Approval
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"approvals", nil, &out)
}

// CancelApproval cancels the request id: the sign-in is refused.
// ErrNotFound: it does not wait any more.
func (c *Client) CancelApproval(ctx context.Context, who Caller, id string) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"approvals/"+url.PathEscape(id)+"/cancel", struct{}{}, nil)
}
