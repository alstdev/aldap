package main

// This file: aldapctl privacy requests, request and log: the data requests
// of people (SPEC §27.4) and the log of actions with personal data (SPEC
// §27.6), the same actions as the console.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// logPage is the number of entries aldapctl reads from the API at once.
const logPage = 500

type dataRequest struct {
	ID           string     `json:"id"`
	Account      string     `json:"account"`
	Name         string     `json:"name"`
	Type         string     `json:"type"`
	Source       string     `json:"source"`
	Note         string     `json:"note"`
	Comment      string     `json:"comment"`
	Created      time.Time  `json:"created"`
	RegisteredBy string     `json:"registered_by"`
	Consider     string     `json:"consider"`
	Due          string     `json:"due"`
	Closed       *time.Time `json:"closed"`
	Outcome      string     `json:"outcome"`
	Answer       string     `json:"answer"`
	ClosedBy     string     `json:"closed_by"`
	Copy         string     `json:"copy"`
	CopyUntil    *time.Time `json:"copy_until"`
	CopyLang     string     `json:"copy_lang"`
}

type dataRequests struct {
	Items  []dataRequest `json:"items"`
	Open   int           `json:"open"`
	Closed int           `json:"closed"`
}

type logEntry struct {
	Time    time.Time `json:"t"`
	Action  string    `json:"a"`
	What    []string  `json:"w"`
	By      string    `json:"by"`
	Role    string    `json:"role"`
	Purpose string    `json:"p"`
	Request *struct {
		ID      string    `json:"id"`
		Type    string    `json:"type"`
		Created time.Time `json:"created"`
	} `json:"r"`
}

type privacyLog struct {
	Account string     `json:"account"`
	Total   int        `json:"total"`
	Entries []logEntry `json:"entries"`
}

// requestTypes are the types of a request with the words of the console.
var requestTypes = map[string]string{
	"copy":    "copy of my data",
	"rectify": "correct data",
	"erase":   "delete data or restrict processing",
	"object":  "objection to processing",
}

func (c *client) DataRequests(ctx context.Context, state string) (dataRequests, error) {
	var v dataRequests
	return v, c.getJSON(ctx, "/v1/privacy/requests?state="+url.QueryEscape(state), &v)
}

func (c *client) DataRequest(ctx context.Context, id string) (dataRequest, error) {
	var v dataRequest
	return v, c.getJSON(ctx, "/v1/privacy/requests/"+url.PathEscape(id), &v)
}

func (c *client) RegisterRequest(ctx context.Context, in map[string]string) (dataRequest, error) {
	var v dataRequest
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/requests", in, &v)
}

func (c *client) CloseRequest(ctx context.Context, id string, in map[string]string) (dataRequest, error) {
	var v dataRequest
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/requests/"+url.PathEscape(id), in, &v)
}

func (c *client) FormCopy(ctx context.Context, id, lang string) (dataRequest, error) {
	var v dataRequest
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/privacy/requests/"+url.PathEscape(id)+"/copy", map[string]string{"lang": lang}, &v)
}

func (c *client) CopyFile(ctx context.Context, id string) ([]byte, error) {
	return c.request(ctx, http.MethodGet, "/v1/privacy/requests/"+url.PathEscape(id)+"/copy", "", nil)
}

func (c *client) PrivacyLog(ctx context.Context, user string, offset int) (privacyLog, error) {
	q := url.Values{"account": {user}, "offset": {strconv.Itoa(offset)}, "limit": {strconv.Itoa(logPage)}}
	var v privacyLog
	return v, c.getJSON(ctx, "/v1/privacy/log?"+q.Encode(), &v)
}

// cmdPrivacyRequests lists the open requests, or the closed ones.
func cmdPrivacyRequests(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	state := "open"
	if s.o.closed {
		state = "closed"
	}
	v, err := c.DataRequests(s.ctx(), state)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	t := table(s.out())
	if state == "open" {
		fmt.Fprintln(t, "ID\tUSER\tREQUEST\tSOURCE\tSENT\tCONSIDER BY\tFULFILL BY")
		for _, r := range v.Items {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Account, requestTypes[r.Type], r.Source, r.Created.Local().Format(time.DateOnly), r.Consider, r.Due)
		}
	} else {
		fmt.Fprintln(t, "ID\tUSER\tREQUEST\tSOURCE\tSENT\tCLOSED\tDECISION")
		for _, r := range v.Items {
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", r.ID, r.Account, requestTypes[r.Type], r.Source, r.Created.Local().Format(time.DateOnly), closedDay(r.Closed), r.Outcome)
		}
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	fmt.Fprintf(s.out(), "waiting for an answer: %d, closed: %d\n", v.Open, v.Closed)
	return nil
}

func closedDay(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.Local().Format(time.DateOnly)
}

// cmdPrivacyRequest shows one request.
func cmdPrivacyRequest(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	r, err := c.DataRequest(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(r)
	}
	writeRequest(s.out(), &r)
	return nil
}

func writeRequest(w io.Writer, r *dataRequest) {
	t := table(w)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(t, "%s\t%s\n", k, v)
		}
	}
	row("id", r.ID)
	row("user", strings.TrimSpace(r.Account+" "+paren(r.Name)))
	row("request", requestTypes[r.Type])
	row("source", r.Source)
	row("sent", r.Created.Local().Format(time.DateOnly))
	row("how it came", r.Note)
	row("registered by", r.RegisteredBy)
	row("consider by", r.Consider)
	row("fulfill by", r.Due)
	row("comment", r.Comment)
	if r.Closed != nil {
		row("closed", closedDay(r.Closed))
		row("decision", r.Outcome)
		row("answer", r.Answer)
		row("closed by", r.ClosedBy)
	}
	if r.Copy != "" {
		row("copy", copyState(r))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
}

// copyState is the state of the copy of data of a request in words.
func copyState(r *dataRequest) string {
	until := ""
	if r.CopyUntil != nil {
		until = r.CopyUntil.Local().Format(time.DateOnly)
	}
	switch {
	case r.Copy == "ready" && r.Source == "page":
		return "ready; the person downloads it on the user page until " + until
	case r.Copy == "ready":
		return "ready; download it with «privacy request download " + r.ID + " --out FILE» until " + until
	case r.Copy == "downloaded":
		return "downloaded by the person and deleted"
	default:
		return "deleted after " + until
	}
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return "(" + s + ")"
}

// cmdPrivacyRequestAdd registers a written request.
func cmdPrivacyRequestAdd(s *session, _ []string) error {
	if s.o.user == "" || s.o.reqType == "" || strings.TrimSpace(s.o.note) == "" {
		return usagef("privacy request add: give --user, --type and --note (how the request came)")
	}
	if _, ok := requestTypes[s.o.reqType]; !ok {
		return usagef("--type %q: copy, rectify, erase or object", s.o.reqType)
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("register a written request «%s» of %s", requestTypes[s.o.reqType], s.o.user)); err != nil {
		return err
	}
	r, err := c.RegisterRequest(s.ctx(), map[string]string{"account": s.o.user, "type": s.o.reqType, "note": s.o.note,
		"received": s.o.received, "comment": s.o.comment})
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(r)
	}
	fmt.Fprintf(s.out(), "request %s registered: consider by %s, fulfill by %s\n", r.ID, r.Consider, r.Due)
	return nil
}

// cmdPrivacyRequestClose records the decision on a request.
func cmdPrivacyRequestClose(s *session, args []string) error {
	if s.o.outcome != "done" && s.o.outcome != "refused" {
		return usagef("privacy request close: give --outcome done or refused")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	r, err := c.DataRequest(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("close the request «%s» of %s as %s (the person sees the decision and the answer)", requestTypes[r.Type], r.Account, s.o.outcome)); err != nil {
		return err
	}
	r, err = c.CloseRequest(s.ctx(), args[0], map[string]string{"outcome": s.o.outcome, "answer": s.o.answer})
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(r)
	}
	fmt.Fprintf(s.out(), "request %s closed: %s\n", r.ID, r.Outcome)
	return nil
}

// cmdPrivacyRequestCopy forms the copy of data of a request for a copy
// and closes the request (SPEC §27.3).
func cmdPrivacyRequestCopy(s *session, args []string) error {
	if s.o.lang != "en" && s.o.lang != "uk" {
		return usagef("privacy request copy: give --lang en or uk, the language of the copy")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	r, err := c.DataRequest(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if err := s.confirm(fmt.Sprintf("form the copy of data of %s and close the request «%s»", r.Account, requestTypes[r.Type])); err != nil {
		return err
	}
	r, err = c.FormCopy(s.ctx(), args[0], s.o.lang)
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(r)
	}
	fmt.Fprintf(s.out(), "request %s closed: copy %s\n", r.ID, copyState(&r))
	return nil
}

// cmdPrivacyRequestDownload saves the copy of data of a written request.
func cmdPrivacyRequestDownload(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	b, err := c.CopyFile(s.ctx(), args[0])
	if err != nil {
		return err
	}
	if s.o.out != "" {
		if err := s.writeOut(b); err != nil {
			return err
		}
		fmt.Fprintf(s.app.stderr, "wrote %s\n", s.o.out)
		return nil
	}
	_, err = s.out().Write(b)
	return err
}

// cmdPrivacyLog prints the log of actions with personal data of a person.
func cmdPrivacyLog(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	var all privacyLog
	for {
		page, err := c.PrivacyLog(s.ctx(), args[0], len(all.Entries))
		if err != nil {
			return err
		}
		all.Account, all.Total = page.Account, page.Total
		all.Entries = append(all.Entries, page.Entries...)
		if len(page.Entries) == 0 || len(all.Entries) >= page.Total {
			break
		}
	}
	if all.Entries == nil {
		all.Entries = []logEntry{}
	}
	if s.o.json {
		return s.printJSON(all)
	}
	t := table(s.out())
	fmt.Fprintln(t, "WHEN\tWHO\tROLE\tACTION\tPURPOSE")
	for _, e := range all.Entries {
		action := e.Action
		if len(e.What) > 0 {
			action += ": " + strings.Join(e.What, ", ")
		}
		purpose := e.Purpose
		if e.Request != nil {
			purpose = fmt.Sprintf("request «%s» of %s", requestTypes[e.Request.Type], e.Request.Created.Local().Format(time.DateOnly))
		}
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\t%s\n", e.Time.Local().Format("2006-01-02 15:04"), dash(orSystem(e.By)), dash(e.Role), action, purpose)
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	fmt.Fprintf(s.out(), "%d entries of %s\n", all.Total, all.Account)
	return nil
}

func orSystem(by string) string {
	if by == "" {
		return "system"
	}
	return by
}
