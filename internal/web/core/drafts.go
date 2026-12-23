package core

import (
	"context"
	"net/http"
	"net/url"
	"time"
)

// Codes of the refusals of a draft.
const (
	CodeDraftChanged   = "draft_changed"
	CodeDraftDiverged  = "draft_diverged"
	CodeDraftInvalid   = "draft_invalid"
	CodeChangeRequired = "change_required"
	CodeNoStore        = "no_store"
)

// ActionApply is the action the browser signs to apply a draft.
const ActionApply = "apply"

// KeyInfo is one key of the configuration the console can set.
type KeyInfo struct {
	Key      string `json:"key"`
	Type     string `json:"type"`
	Value    string `json:"value,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
	Critical bool   `json:"critical,omitempty"`
	Restart  bool   `json:"restart,omitempty"`
}

// DraftEntry is one key of a draft.
type DraftEntry struct {
	Key      string `json:"key"`
	Type     string `json:"type"`
	Value    string `json:"value,omitempty"`
	Current  string `json:"current,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Remove   bool   `json:"remove,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
	Critical bool   `json:"critical,omitempty"`
	Restart  bool   `json:"restart,omitempty"`
	Diverged bool   `json:"diverged,omitempty"`
}

// Draft is the draft of the session; without the permission of the
// server only Exists, Changes, Started, Changed, Digest and Request are
// set.
type Draft struct {
	Exists   bool          `json:"exists"`
	Changes  int           `json:"changes"`
	Started  *time.Time    `json:"started,omitempty"`
	Changed  *time.Time    `json:"changed,omitempty"`
	Digest   string        `json:"digest,omitempty"`
	Entries  []DraftEntry  `json:"entries,omitempty"`
	Errors   []ConfigIssue `json:"errors,omitempty"`
	Stale    bool          `json:"stale,omitempty"`
	Critical bool          `json:"critical,omitempty"`
	// Request is the request of the kind change of the session.
	Request *ChangeRequest `json:"request,omitempty"`
}

// Summary reports a draft shown without its values: the session has no
// permission of the server.
func (d Draft) Summary() bool { return d.Exists && len(d.Entries) == 0 }

// ChangeRequest is the request of the kind change of the session: it
// asks to apply the draft on the server (SPEC §33.5).
type ChangeRequest struct {
	// State is pending, approved, rejected or invalid.
	State   string    `json:"state"`
	Code    string    `json:"code"`
	Expires time.Time `json:"expires"`
}

// States of a request of the kind change.
const (
	ChangePending  = "pending"
	ChangeApproved = "approved"
	ChangeRejected = "rejected"
	ChangeInvalid  = "invalid"
)

// RequestChange is the kind of a request to apply the draft on the
// server; ActionChange is the action the browser signs for it, over the
// digest of the draft.
const (
	RequestChange = "change"
	ActionChange  = "change"
)

// AdminChangeRequest asks the core to apply the draft of digest on the
// server, with the signature of the browser over a challenge that names
// the action (ActionChange) and the digest.
func (c *Client) AdminChangeRequest(ctx context.Context, who Caller, digest, challenge, signature string) (ChangeRequest, error) {
	in := struct {
		Kind      string `json:"kind"`
		Digest    string `json:"digest"`
		Challenge string `json:"challenge"`
		Signature string `json:"signature"`
	}{RequestChange, digest, challenge, signature}
	var out ChangeRequest
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"requests", in, &out)
}

// DraftApplied names the keys a draft changed.
type DraftApplied struct {
	Keys    []string `json:"keys"`
	Restart []string `json:"restart"`
}

// AdminConfigKey describes a key the console can set; ErrPermit without
// the permission of the server, ErrInvalid for a key it cannot set.
func (c *Client) AdminConfigKey(ctx context.Context, who Caller, key string) (KeyInfo, error) {
	var out KeyInfo
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"config/key?key="+url.QueryEscape(key), nil, &out)
}

// GuideApproveMode is the explanation of the ways people confirm sign-ins.
const GuideApproveMode = "approve_mode"

// AdminGuides lists the explanations of the console the account of the
// session closed.
func (c *Client) AdminGuides(ctx context.Context, who Caller) ([]string, error) {
	var out struct {
		Seen []string `json:"seen"`
	}
	err := c.do(ctx, who, http.MethodGet, adminPrefix+"guides", nil, &out)
	return out.Seen, err
}

// AdminGuideSeen closes the explanation name for the account of the
// session.
func (c *Client) AdminGuideSeen(ctx context.Context, who Caller, name string) error {
	return c.do(ctx, who, http.MethodPost, adminPrefix+"guides/"+url.PathEscape(name)+"/seen", struct{}{}, nil)
}

// AdminDraft returns the draft of the session.
func (c *Client) AdminDraft(ctx context.Context, who Caller) (Draft, error) {
	var out Draft
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"draft", nil, &out)
}

// AdminDraftSave puts one key into the draft of the session: its value
// as JSON text, or with drop takes it out of the draft.
func (c *Client) AdminDraftSave(ctx context.Context, who Caller, key, value string, drop bool) (Draft, error) {
	in := struct {
		Key   string `json:"key"`
		Value string `json:"value,omitempty"`
		Drop  bool   `json:"drop,omitempty"`
	}{key, value, drop}
	var out Draft
	return out, c.do(ctx, who, http.MethodPut, adminPrefix+"draft", in, &out)
}

// AdminDraftReturn puts the return of a key to the value of the
// configuration file into the draft of the session.
func (c *Client) AdminDraftReturn(ctx context.Context, who Caller, key string) error {
	in := struct {
		Key    string `json:"key"`
		Remove bool   `json:"remove"`
	}{key, true}
	return c.do(ctx, who, http.MethodPut, adminPrefix+"draft", in, nil)
}

// AdminDraftDelete removes the draft of the session.
func (c *Client) AdminDraftDelete(ctx context.Context, who Caller) error {
	return c.do(ctx, who, http.MethodDelete, adminPrefix+"draft", nil, nil)
}

// AdminDraftReview takes the values in force as the new base of the
// draft.
func (c *Client) AdminDraftReview(ctx context.Context, who Caller) (Draft, error) {
	var out Draft
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"draft/review", struct{}{}, &out)
}

// AdminDraftApply applies the draft of digest, with the signature of the
// browser over a challenge that names the action ActionApply and the
// digest.
func (c *Client) AdminDraftApply(ctx context.Context, who Caller, digest, challenge, signature string) (DraftApplied, error) {
	in := struct {
		Digest    string `json:"digest"`
		Challenge string `json:"challenge"`
		Signature string `json:"signature"`
	}{digest, challenge, signature}
	var out DraftApplied
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"draft/apply", in, &out)
}

// AdminConfigReset returns key to the value of the configuration file.
func (c *Client) AdminConfigReset(ctx context.Context, who Caller, key string) error {
	in := struct {
		Key string `json:"key"`
	}{key}
	return c.do(ctx, who, http.MethodPost, adminPrefix+"config/reset", in, nil)
}
