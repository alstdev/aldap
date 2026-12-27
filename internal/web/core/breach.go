package core

import (
	"context"
	"errors"
	"net/http"
	"time"
)

// ErrBreachClosed reports that the breach is closed already.
var ErrBreachClosed = errors.New("core: the breach is closed")

// Decisions on notifying the authority and the people (SPEC §27.10).
const (
	NotifyUndecided = "undecided"
	NotifyDone      = "notified"
	NotifyNot       = "not_notified"
)

// NotifyDecisions lists the decisions in the order of the forms.
var NotifyDecisions = []string{NotifyDone, NotifyNot, NotifyUndecided}

// BreachCountdown is the 72-hour countdown from the time of learning.
const BreachCountdown = 72 * time.Hour

// Bounds of a breach: the texts and the categories in characters, the
// number of people.
const (
	BreachTextMaxLen = 4000
	BreachLineMaxLen = 1000
	BreachPeopleMax  = 100_000_000
)

// BreachFacts are what the administrator records of a breach.
type BreachFacts struct {
	What      string    `json:"what"`
	Found     time.Time `json:"found"`
	Data      string    `json:"data"`
	Whose     string    `json:"whose"`
	People    int       `json:"people"`
	Effects   string    `json:"effects"`
	Measures  string    `json:"measures"`
	Authority string    `json:"authority"`
	Subjects  string    `json:"subjects"`
	Why       string    `json:"why"`
}

// Breach is one record of the journal of data breaches.
type Breach struct {
	ID string `json:"id"`
	BreachFacts
	Created   time.Time  `json:"created"`
	CreatedBy string     `json:"created_by"`
	Updated   *time.Time `json:"updated,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	Closed    *time.Time `json:"closed,omitempty"`
	ClosedBy  string     `json:"closed_by,omitempty"`
	Summary   string     `json:"summary,omitempty"`
	Reminded  bool       `json:"reminded,omitempty"`
}

// Open reports whether the breach is not closed.
func (b *Breach) Open() bool { return b.Closed == nil }

// Ends is the end of the 72-hour countdown.
func (b *Breach) Ends() time.Time { return b.Found.Add(BreachCountdown) }

// Breaches is the journal, the latest learned first.
type Breaches struct {
	Items []Breach `json:"items"`
}

// Items of the compliance page (SPEC §27.8), in its order.
const (
	CheckController = "controller"
	CheckNotice     = "notice"
	CheckTerms      = "terms"
	CheckBreached   = "breached_list"
	CheckRegister   = "register"
	CheckRequests   = "requests"
	CheckBackup     = "backup"
	CheckBreaches   = "breaches"
	CheckRecipients = "recipients"
	CheckRead       = "notice_read"
	CheckLogs       = "security_logs"
)

// States of an item of the compliance page.
const (
	StateDone     = "done"
	StateAction   = "action"
	StateUnmarked = "unmarked"
)

// Missing settings of the controller item.
const (
	MissingController = "controller_name"
	MissingAddress    = "controller_address"
	MissingContact    = "contact"
)

// Terms of the requests item.
const (
	TermConsider = "consider"
	TermFulfil   = "fulfill"
)

// TermCount counts the open requests whose term runs out.
type TermCount struct {
	Term  string `json:"term"`
	Count int    `json:"count"`
	// Date is the nearest end of the term, YYYY-MM-DD.
	Date string `json:"date"`
	Late bool   `json:"late,omitempty"`
}

// Mark records who made sure of something and when.
type Mark struct {
	At time.Time `json:"at"`
	By string    `json:"by"`
}

// ComplianceItem is one item of the compliance page.
type ComplianceItem struct {
	ID        string         `json:"id"`
	State     string         `json:"state"`
	Missing   []string       `json:"missing,omitempty"`
	Published bool           `json:"published,omitempty"`
	Reasons   []string       `json:"reasons,omitempty"`
	Terms     map[string]int `json:"terms,omitempty"`
	Exported  *time.Time     `json:"exported,omitempty"`
	Requests  []TermCount    `json:"requests,omitempty"`
	Marked    *Mark          `json:"marked,omitempty"`
	// Scheduled: the core writes scheduled copies of the store;
	// LastBackup is the last successful one.
	Scheduled  bool       `json:"scheduled,omitempty"`
	LastBackup *time.Time `json:"last_backup,omitempty"`
	Overdue    int        `json:"overdue,omitempty"`
	// Closed counts the recipients without a place, which get nothing; Unread
	// the people who have not read the notice in force.
	Closed int `json:"closed,omitempty"`
	Unread int `json:"unread,omitempty"`
}

// Compliance is the compliance page.
type Compliance struct {
	Items []ComplianceItem `json:"items"`
}

// RegisterFileName is the name of a downloaded register of processing in
// lang.
func RegisterFileName(lang string) string { return "register-" + lang + ".md" }

// AdminBreaches returns the journal of data breaches.
func (c *Client) AdminBreaches(ctx context.Context, who Caller) (Breaches, error) {
	var out Breaches
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/breaches", nil, &out)
}

// AdminBreach returns one breach. ErrNotFound: no such breach.
func (c *Client) AdminBreach(ctx context.Context, who Caller, id string) (Breach, error) {
	var out Breach
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/breaches/"+seg(id), nil, &out)
}

// AdminBreachCreate records a breach. ErrInvalid: a fact is wrong.
func (c *Client) AdminBreachCreate(ctx context.Context, who Caller, in BreachFacts) (Breach, error) {
	var out Breach
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/breaches", in, &out)
}

// AdminBreachUpdate replaces the facts of a breach, also of a closed one.
// ErrInvalid: a fact is wrong; ErrNotFound: no such breach.
func (c *Client) AdminBreachUpdate(ctx context.Context, who Caller, id string, in BreachFacts) (Breach, error) {
	var out Breach
	return out, c.do(ctx, who, http.MethodPatch, adminPrefix+"privacy/breaches/"+seg(id), in, &out)
}

// AdminBreachClose closes a breach with a summary. ErrInvalid: no
// summary; ErrBreachClosed: it is closed already.
func (c *Client) AdminBreachClose(ctx context.Context, who Caller, id, summary string) (Breach, error) {
	in := struct {
		Summary string `json:"summary"`
	}{summary}
	var out Breach
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/breaches/"+seg(id)+"/close", in, &out)
}

// AdminRegister exports the register of processing in lang as Markdown;
// it needs a 2FA code every time. ErrCode: the code was not accepted.
func (c *Client) AdminRegister(ctx context.Context, who Caller, lang, code string) ([]byte, error) {
	in := struct {
		Lang string `json:"lang"`
		Code string `json:"code"`
	}{lang, code}
	var out []byte
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/register", in, &out)
}

// AdminCompliance returns the compliance page.
func (c *Client) AdminCompliance(ctx context.Context, who Caller) (Compliance, error) {
	var out Compliance
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/compliance", nil, &out)
}

// AdminMarkBackup records that the administrator made sure the store is
// backed up.
func (c *Client) AdminMarkBackup(ctx context.Context, who Caller) (Mark, error) {
	var out Mark
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/compliance/backup", struct{}{}, &out)
}
