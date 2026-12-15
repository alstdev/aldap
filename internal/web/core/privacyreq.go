package core

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// Sentinel errors of the data requests.
var (
	// ErrRequestOpen: a request of the type is already waiting for an
	// answer.
	ErrRequestOpen = errors.New("core: a request of this type is open")
	// ErrRequestClosed: the request is closed already.
	ErrRequestClosed = errors.New("core: the request is closed")
	// ErrNoCopy: the request has no copy of data to download (none was
	// formed, it was downloaded or its term passed).
	ErrNoCopy = errors.New("core: no copy of data to download")
)

// States of the copy of data of a request.
const (
	CopyReady      = "ready"
	CopyDownloaded = "downloaded"
	CopyExpired    = "expired"
)

// CopyFileName is the name of a downloaded copy of data.
const CopyFileName = "copy-of-data.html"

// Types of a data request (SPEC §27.4).
const (
	RequestCopy    = "copy"
	RequestRectify = "rectify"
	RequestErase   = "erase"
	RequestObject  = "object"
)

// RequestTypes lists the types in the order of the forms.
var RequestTypes = []string{RequestCopy, RequestRectify, RequestErase, RequestObject}

// Sources, outcomes and states of a data request.
const (
	SourcePage     = "page"
	SourceLetter   = "letter"
	OutcomeDone    = "done"
	OutcomeRefused = "refused"
	RequestsOpen   = "open"
	RequestsClosed = "closed"
)

// Bounds of the texts of a data request, in characters.
const (
	RequestCommentMaxLen = 1000
	RequestAnswerMaxLen  = 2000
	RequestNoteMaxLen    = 256
)

// DateLayout is the layout of the dates of the terms.
const DateLayout = time.DateOnly

// DataRequest is a data request as the console shows it.
type DataRequest struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	// Name is the display name of the person, when known.
	Name string `json:"name,omitempty"`
	// DirID is the entryUUID of a user of the own directory.
	DirID   string `json:"dir_id,omitempty"`
	Type    string `json:"type"`
	Source  string `json:"source"`
	Note    string `json:"note,omitempty"`
	Comment string `json:"comment,omitempty"`
	// Lang is the language of the page the person sent the request from.
	Lang    string    `json:"lang,omitempty"`
	Created time.Time `json:"created"`
	// RegisteredBy is the employee who registered a written request.
	RegisteredBy string `json:"registered_by,omitempty"`
	// Consider and Due are dates (DateLayout).
	Consider string     `json:"consider"`
	Due      string     `json:"due"`
	Closed   *time.Time `json:"closed,omitempty"`
	Outcome  string     `json:"outcome,omitempty"`
	Answer   string     `json:"answer,omitempty"`
	ClosedBy string     `json:"closed_by,omitempty"`
	// Seen tells that the person opened the answer; Reminded lists the
	// terms reminded of.
	Seen     bool     `json:"seen,omitempty"`
	Reminded []string `json:"reminded,omitempty"`
	// Copy is the state of the copy of data formed for the request;
	// CopyUntil is when a ready copy is deleted.
	Copy      string     `json:"copy,omitempty"`
	CopyUntil *time.Time `json:"copy_until,omitempty"`
	CopyLang  string     `json:"copy_lang,omitempty"`
}

// Open reports whether the request waits for an answer.
func (r *DataRequest) Open() bool { return r.Closed == nil }

// DataRequests is a list of requests of one state with the counts of
// both.
type DataRequests struct {
	Items  []DataRequest `json:"items"`
	Open   int           `json:"open"`
	Closed int           `json:"closed"`
}

// DataRequestNew registers a written request; Received is a date
// (DateLayout), empty for today.
type DataRequestNew struct {
	Account  string `json:"account"`
	Type     string `json:"type"`
	Note     string `json:"note"`
	Received string `json:"received,omitempty"`
	Comment  string `json:"comment,omitempty"`
}

// Actions and purposes of the log of actions with personal data.
const (
	LogCollect  = "collect"
	LogChange   = "change"
	LogView     = "view"
	LogExport   = "export"
	LogDelete   = "delete"
	LogRestrict = "restrict"

	PurposeRecords = "records"
	PurposeAccount = "account"
	PurposeRequest = "request"
)

// LogRequest names the request an entry of the log answers.
type LogRequest struct {
	ID      string    `json:"id"`
	Type    string    `json:"type"`
	Created time.Time `json:"created"`
}

// LogEntry is an entry of the log of actions with personal data.
type LogEntry struct {
	Time   time.Time `json:"t"`
	Action string    `json:"a"`
	// What names the fields of a change or the kind of an export.
	What []string `json:"w,omitempty"`
	// By is the employee or the API client; empty for the system.
	By      string      `json:"by,omitempty"`
	Role    string      `json:"role,omitempty"`
	Purpose string      `json:"p"`
	Request *LogRequest `json:"r,omitempty"`
}

// PrivacyLog is a page of the log of a person.
type PrivacyLog struct {
	Account string     `json:"account"`
	Total   int        `json:"total"`
	Entries []LogEntry `json:"entries"`
}

// LogPageSize is the number of entries of a page of the log.
const LogPageSize = 5

// PortalRequest is a data request as the person sees it.
type PortalRequest struct {
	ID      string     `json:"id"`
	Type    string     `json:"type"`
	Source  string     `json:"source"`
	Comment string     `json:"comment,omitempty"`
	Created time.Time  `json:"created"`
	Due     string     `json:"due"`
	Closed  *time.Time `json:"closed,omitempty"`
	Outcome string     `json:"outcome,omitempty"`
	Answer  string     `json:"answer,omitempty"`
	Seen    bool       `json:"seen"`
	// Contact is the contact for questions about personal data, given
	// with one request.
	Contact string `json:"contact,omitempty"`
	// Copy is the state of the copy of data of a request sent on the
	// page; CopyUntil is when a ready copy is deleted.
	Copy      string     `json:"copy,omitempty"`
	CopyUntil *time.Time `json:"copy_until,omitempty"`
}

// Open reports whether the request waits for an answer.
func (r *PortalRequest) Open() bool { return r.Closed == nil }

// DataChange is a row of «Changes of your data»: the day and the kind.
type DataChange struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"`
}

// PortalPrivacy is what the account page shows of personal data.
type PortalPrivacy struct {
	Requests   []PortalRequest `json:"requests"`
	Answered   bool            `json:"answered"`
	Changes    []DataChange    `json:"changes"`
	ChangeDays int             `json:"change_days"`
}

// AdminRequests lists the requests of a state (RequestsOpen or
// RequestsClosed).
func (c *Client) AdminRequests(ctx context.Context, who Caller, state string) (DataRequests, error) {
	var out DataRequests
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/requests"+query(url.Values{"state": {state}}), nil, &out)
}

// AdminRequest returns one request; ErrNotFound for an unknown id.
func (c *Client) AdminRequest(ctx context.Context, who Caller, id string) (DataRequest, error) {
	var out DataRequest
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/requests/"+seg(id), nil, &out)
}

// AdminRequestRegister registers a written request. ErrNotFound: no such
// person; ErrRequestOpen: a request of the type waits for an answer;
// ErrInvalid: a field is wrong.
func (c *Client) AdminRequestRegister(ctx context.Context, who Caller, in DataRequestNew) (DataRequest, error) {
	var out DataRequest
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/requests", in, &out)
}

// AdminRequestClose records the decision on a request. ErrRequestClosed:
// it is closed already; ErrInvalid: the answer is missing or too long.
func (c *Client) AdminRequestClose(ctx context.Context, who Caller, id, outcome, answer string) (DataRequest, error) {
	in := struct {
		Outcome string `json:"outcome"`
		Answer  string `json:"answer,omitempty"`
	}{outcome, answer}
	var out DataRequest
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/requests/"+seg(id)+"/close", in, &out)
}

// AdminCopyForm forms the copy of data of an open request for a copy in
// lang and closes the request; it needs a 2FA code. ErrCode: the code was
// not accepted; ErrRequestClosed: the request is closed already.
func (c *Client) AdminCopyForm(ctx context.Context, who Caller, id, lang, code string) (DataRequest, error) {
	in := struct {
		Lang string `json:"lang"`
		Code string `json:"code"`
	}{lang, code}
	var out DataRequest
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/requests/"+seg(id)+"/copy", in, &out)
}

// AdminCopyFile returns the copy of data of a written request; it needs a
// 2FA code every time. ErrNoCopy: no copy waits.
func (c *Client) AdminCopyFile(ctx context.Context, who Caller, id, code string) ([]byte, error) {
	in := struct {
		Code string `json:"code"`
	}{code}
	var out []byte
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/requests/"+seg(id)+"/copy/file", in, &out)
}

// AdminUserLog returns page n (from 1) of the log of actions with the
// personal data of an account.
func (c *Client) AdminUserLog(ctx context.Context, who Caller, account string, page int) (PrivacyLog, error) {
	var out PrivacyLog
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"users/"+seg(account)+"/log"+query(url.Values{"page": {strconv.Itoa(page)}}), nil, &out)
}

// PortalRequest returns a request of the signed-in person; opening an
// answer marks it as seen. ErrNotFound for a request of another person.
func (c *Client) PortalRequest(ctx context.Context, who Caller, id string) (PortalRequest, error) {
	var out PortalRequest
	return out, c.do(ctx, who, http.MethodGet, portalPrefix+"requests/"+seg(id), nil, &out)
}

// PortalRequestCreate sends a request of the signed-in person.
// ErrRequestOpen: a request of the type waits for an answer.
func (c *Client) PortalRequestCreate(ctx context.Context, who Caller, typ, comment, lang string) (PortalRequest, error) {
	in := struct {
		Type    string `json:"type"`
		Comment string `json:"comment,omitempty"`
		Lang    string `json:"lang,omitempty"`
	}{typ, comment, lang}
	var out PortalRequest
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"requests", in, &out)
}

// PortalCopy hands the signed-in person the copy of data of a request,
// once, after the current password and the 2FA code. ErrCredentials: the
// password or the code was not accepted; ErrNoCopy: no copy waits.
func (c *Client) PortalCopy(ctx context.Context, who Caller, id, password, code string) ([]byte, error) {
	in := struct {
		Password string `json:"password"`
		Code     string `json:"code,omitempty"`
	}{password, code}
	var out []byte
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"requests/"+seg(id)+"/copy", in, &out)
}
