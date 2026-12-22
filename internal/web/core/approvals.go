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
}

// PortalApprovals are the requests of the person that wait.
type PortalApprovals struct {
	// Coded: the session passed the 2FA code, so it may answer; without
	// it Requests is empty.
	Coded    bool             `json:"coded"`
	Requests []PortalApproval `json:"requests"`
	// PausedUntil is the end of a pause of the approvals; nil without one.
	PausedUntil *time.Time `json:"paused_until,omitempty"`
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
