package privacy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Types of a data request (SPEC §27.4).
const (
	// ReqCopy: a copy of the data of the person.
	ReqCopy = "copy"
	// ReqRectify: correct data.
	ReqRectify = "rectify"
	// ReqErase: delete data or restrict processing.
	ReqErase = "erase"
	// ReqObject: an objection to processing.
	ReqObject = "object"
)

// RequestTypes lists the types in the order the pages show them.
var RequestTypes = []string{ReqCopy, ReqRectify, ReqErase, ReqObject}

// Where a request came from.
const (
	// SourcePage: the person sent it on the user page.
	SourcePage = "page"
	// SourceLetter: an administrator registered a written request.
	SourceLetter = "letter"
)

// Outcomes of a closed request.
const (
	OutcomeDone    = "done"
	OutcomeRefused = "refused"
)

// Terms of a request.
const (
	// TermConsider: the date by which the request is considered.
	TermConsider = "consider"
	// TermFulfil: the date by which it is fulfilled.
	TermFulfil = "fulfill"
)

// Bounds of the texts of a request, in characters.
const (
	MaxComment = 1000
	MaxAnswer  = 2000
	MaxNote    = 256
)

// DateLayout is the layout of the dates of a request.
const DateLayout = time.DateOnly

// Sentinel errors of requests.
var (
	// ErrRequestOpen: a request of this type of the person waits for an
	// answer.
	ErrRequestOpen = errors.New("privacy: a request of this type is already waiting for an answer")
	// ErrRequestClosed: the request is closed already.
	ErrRequestClosed = errors.New("privacy: the request is closed")
)

// Request is a data request of a person.
type Request struct {
	ID string `json:"id"`
	// Key is the account key; Account the user name when it was made.
	Key     string `json:"key,omitempty"`
	Account string `json:"account"`
	Type    string `json:"type"`
	Source  string `json:"source"`
	// Note tells how a written request came; never shown to the person.
	Note string `json:"note,omitempty"`
	// Comment is the text of the person, or what a written request asks.
	Comment string `json:"comment,omitempty"`
	// Lang is the language of the user page when the person sent it.
	Lang string `json:"lang,omitempty"`
	// Created is when it was sent; for a written request, noon of the day
	// it was received.
	Created time.Time `json:"created"`
	// RegisteredBy is the administrator who registered a written request.
	RegisteredBy string `json:"registered_by,omitempty"`
	// Consider and Due are the dates of the terms (DateLayout).
	Consider string `json:"consider"`
	Due      string `json:"due"`
	// Closed, Outcome, Answer and ClosedBy describe the decision.
	Closed   *time.Time `json:"closed,omitempty"`
	Outcome  string     `json:"outcome,omitempty"`
	Answer   string     `json:"answer,omitempty"`
	ClosedBy string     `json:"closed_by,omitempty"`
	// Seen tells that the person opened the answer.
	Seen bool `json:"seen,omitempty"`
	// Reminded lists the terms a reminder was sent for.
	Reminded []string `json:"reminded,omitempty"`
	// Copy is the state of the copy of a request for a copy: CopyReady
	// while it is kept, CopyDownloaded or CopyExpired once deleted.
	Copy string `json:"copy,omitempty"`
	// CopyUntil is when a kept copy is deleted if not downloaded;
	// CopyLang is the language of the copy.
	CopyUntil *time.Time `json:"copy_until,omitempty"`
	CopyLang  string     `json:"copy_lang,omitempty"`
}

// Open reports whether the request waits for an answer.
func (r *Request) Open() bool { return r.Closed == nil }

// Ref names the request in the log.
func (r *Request) Ref() *RequestRef {
	return &RequestRef{ID: r.ID, Type: r.Type, Created: r.Created}
}

// NewRequest describes a request to create.
type NewRequest struct {
	Key     string
	Account string
	Type    string
	Source  string
	Comment string
	// Lang: the language of the user page (SourcePage).
	Lang string
	// Note and Received (DateLayout) describe a written request; By is
	// the administrator who registers it.
	Note     string
	Received string
	By       string
}

// Decision closes a request.
type Decision struct {
	Outcome string
	Answer  string
	By      string
}

// Terms returns the dates of the terms of a request of type t sent at
// created, in the time zone of created: «consider» 10 working days
// (Monday–Friday) for a copy and 10 days for the other types; «fulfill»
// the earlier of 30 days and the same day of the next month, the last day
// of that month when it has no such day.
func Terms(t string, created time.Time) (consider, due time.Time) {
	d := time.Date(created.Year(), created.Month(), created.Day(), 0, 0, 0, 0, created.Location())
	if t == ReqCopy {
		consider = addWorkingDays(d, 10)
	} else {
		consider = d.AddDate(0, 0, 10)
	}
	due = d.AddDate(0, 0, 30)
	if m := sameDayNextMonth(d); m.Before(due) {
		due = m
	}
	return consider, due
}

// addWorkingDays adds n days from Monday to Friday; holidays are not
// skipped, so the term is never longer than the one of the law.
func addWorkingDays(d time.Time, n int) time.Time {
	for n > 0 {
		d = d.AddDate(0, 0, 1)
		if wd := d.Weekday(); wd != time.Saturday && wd != time.Sunday {
			n--
		}
	}
	return d
}

// subWorkingDays goes back n days from Monday to Friday.
func subWorkingDays(d time.Time, n int) time.Time {
	for n > 0 {
		d = d.AddDate(0, 0, -1)
		if wd := d.Weekday(); wd != time.Saturday && wd != time.Sunday {
			n--
		}
	}
	return d
}

// sameDayNextMonth returns the same day of the next month, or its last day.
func sameDayNextMonth(d time.Time) time.Time {
	first := time.Date(d.Year(), d.Month()+1, 1, 0, 0, 0, 0, d.Location())
	last := first.AddDate(0, 1, -1).Day()
	return time.Date(first.Year(), first.Month(), min(d.Day(), last), 0, 0, 0, 0, d.Location())
}

func validType(t string) bool { return slices.Contains(RequestTypes, t) }

// cleanText trims a text and checks its length in characters.
func cleanText(v string, limit int, what string) (string, error) {
	v = strings.TrimSpace(v)
	if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
		return "", fmt.Errorf("%w: %s is not text", ErrInvalid, what)
	}
	if utf8.RuneCountInString(v) > limit {
		return "", fmt.Errorf("%w: %s is longer than %d characters", ErrInvalid, what, limit)
	}
	return v, nil
}

func (s *Service) requests() ([]Request, error) {
	var out []Request
	err := s.st.ForEach(store.BucketDataRequests, func(_ string, raw []byte) error {
		var r Request
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("privacy: requests: %w", store.ErrCorrupted)
		}
		out = append(out, r)
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Created.Equal(out[j].Created) {
			return out[i].Created.After(out[j].Created)
		}
		return out[i].ID < out[j].ID
	})
	return out, err
}

func (s *Service) putRequest(r *Request) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	defer s.changes.Add(1)
	return s.st.Put(store.BucketDataRequests, r.ID, raw)
}

func (s *Service) request(id string) (Request, error) {
	raw, err := s.st.Get(store.BucketDataRequests, id)
	if errors.Is(err, store.ErrNotFound) {
		return Request{}, fmt.Errorf("request %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return Request{}, err
	}
	var r Request
	if err := json.Unmarshal(raw, &r); err != nil {
		return Request{}, fmt.Errorf("privacy: requests: %w", store.ErrCorrupted)
	}
	return r, nil
}

// checkNew validates a new request and returns its time of creation.
func (s *Service) checkNew(n *NewRequest) (time.Time, error) {
	if n.Key == "" || n.Account == "" {
		return time.Time{}, fmt.Errorf("%w: no account", ErrInvalid)
	}
	if !validType(n.Type) {
		return time.Time{}, fmt.Errorf("%w: type %q", ErrInvalid, n.Type)
	}
	var err error
	if n.Comment, err = cleanText(n.Comment, MaxComment, "the comment"); err != nil {
		return time.Time{}, err
	}
	// The person says on the page what the request is about; a written
	// request says it in the letter.
	if n.Comment == "" && n.Type != ReqCopy && n.Source == SourcePage {
		return time.Time{}, fmt.Errorf("%w: a comment is required for every request except a copy", ErrInvalid)
	}
	now := s.now()
	switch n.Source {
	case SourcePage:
		return now, nil
	case SourceLetter:
		if n.Note, err = cleanText(n.Note, MaxNote, "the note"); err != nil {
			return time.Time{}, err
		}
		if n.Note == "" {
			return time.Time{}, fmt.Errorf("%w: tell how the written request came", ErrInvalid)
		}
		if n.Received == "" {
			return now, nil
		}
		day, err := time.ParseInLocation(DateLayout, n.Received, now.Location())
		if err != nil {
			return time.Time{}, fmt.Errorf("%w: the date of receipt is not a date", ErrInvalid)
		}
		if day.After(now) {
			return time.Time{}, fmt.Errorf("%w: the date of receipt is later than today", ErrInvalid)
		}
		// Noon of the day, or now when a letter of today is registered in
		// the morning: actions taken after the registration answer it.
		at := day.Add(12 * time.Hour)
		if at.After(now) {
			at = now
		}
		return at, nil
	}
	return time.Time{}, fmt.Errorf("%w: source %q", ErrInvalid, n.Source)
}

// CreateRequest records a new request; a second open request of the same
// type of the person is ErrRequestOpen. It changes nothing else.
func (s *Service) CreateRequest(n NewRequest) (Request, error) {
	created, err := s.checkNew(&n)
	if err != nil {
		return Request{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.requests()
	if err != nil {
		return Request{}, err
	}
	for i := range all {
		if all[i].Key == n.Key && all[i].Type == n.Type && all[i].Open() {
			return Request{}, ErrRequestOpen
		}
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Request{}, fmt.Errorf("privacy: request: %w", err)
	}
	consider, due := Terms(n.Type, created)
	r := Request{ID: hex.EncodeToString(id[:]), Key: n.Key, Account: n.Account, Type: n.Type, Source: n.Source,
		Note: n.Note, Comment: n.Comment, Created: created.UTC().Truncate(time.Second),
		Consider: consider.Format(DateLayout), Due: due.Format(DateLayout)}
	if n.Source == SourcePage {
		r.Lang = n.Lang
	} else {
		r.RegisteredBy = n.By
	}
	if err := s.putRequest(&r); err != nil {
		return Request{}, err
	}
	s.ev.Emit(events.Event{Event: events.DataRequestCreated, Level: events.LevelMedium,
		Data: map[string]any{"type": r.Type, "source": r.Source}})
	return r, nil
}

// Requests returns every request, newest first.
func (s *Service) Requests() ([]Request, error) { return s.requests() }

// AccountRequests returns the requests of one account, newest first.
func (s *Service) AccountRequests(key string) ([]Request, error) {
	all, err := s.requests()
	if err != nil || key == "" {
		return nil, err
	}
	out := []Request{}
	for _, r := range all {
		if r.Key == key {
			out = append(out, r)
		}
	}
	return out, nil
}

// Request returns one request.
func (s *Service) Request(id string) (Request, error) { return s.request(id) }

// AccountRequest returns a request of the account: the request of another
// account is ErrNotFound, as an unknown one.
func (s *Service) AccountRequest(key, id string) (Request, error) {
	r, err := s.request(id)
	if err == nil && (key == "" || r.Key != key) {
		return Request{}, fmt.Errorf("request %q: %w", id, ErrNotFound)
	}
	return r, err
}

// CloseRequest records the decision on an open request. The answer is
// required for a request sent on the user page, except a copy; a copy is
// refused only when the request could not be confirmed as the person's,
// with the fixed text the page shows, and is fulfilled by forming the
// copy. A written request is answered by letter: its answer is optional.
func (s *Service) CloseRequest(id string, d Decision) (Request, error) {
	answer, err := cleanText(d.Answer, MaxAnswer, "the answer")
	if err != nil {
		return Request{}, err
	}
	if d.Outcome != OutcomeDone && d.Outcome != OutcomeRefused {
		return Request{}, fmt.Errorf("%w: outcome %q", ErrInvalid, d.Outcome)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.request(id)
	if err != nil {
		return Request{}, err
	}
	if !r.Open() {
		return Request{}, ErrRequestClosed
	}
	switch {
	case r.Type == ReqCopy && d.Outcome == OutcomeDone:
		return Request{}, fmt.Errorf("%w: a copy request is fulfilled by forming the copy", ErrInvalid)
	case r.Type == ReqCopy:
		answer = ""
	case answer == "" && r.Source == SourcePage:
		return Request{}, fmt.Errorf("%w: an answer is required", ErrInvalid)
	}
	now := s.now().UTC().Truncate(time.Second)
	r.Closed, r.Outcome, r.Answer, r.ClosedBy = &now, d.Outcome, answer, d.By
	if err := s.putRequest(&r); err != nil {
		return Request{}, err
	}
	s.ev.Emit(events.Event{Event: events.DataRequestClosed, Level: events.LevelMedium,
		Data: map[string]any{"type": r.Type, "outcome": r.Outcome, "by": d.By}})
	return r, nil
}

// MarkSeen records that the person opened the answer of a closed request.
func (s *Service) MarkSeen(key, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.request(id)
	if err != nil {
		return err
	}
	if r.Key != key || key == "" {
		return fmt.Errorf("request %q: %w", id, ErrNotFound)
	}
	if r.Open() || r.Seen {
		return nil
	}
	r.Seen = true
	return s.putRequest(&r)
}

// Answered reports whether the account has an answer it has not opened.
func (s *Service) Answered(key string) (bool, error) {
	list, err := s.AccountRequests(key)
	for _, r := range list {
		if !r.Open() && !r.Seen {
			return true, err
		}
	}
	return false, err
}

// OpenRequest returns the open request of the type of the account, nil
// when there is none.
func (s *Service) OpenRequest(key, typ string) (*Request, error) {
	list, err := s.AccountRequests(key)
	for i := range list {
		if list[i].Type == typ && list[i].Open() {
			return &list[i], err
		}
	}
	return nil, err
}

// RequestAt returns the request of the type of the account that was open
// at t, nil when there was none: an action taken then answers it.
func (s *Service) RequestAt(key, typ string, t time.Time) (*Request, error) {
	list, err := s.AccountRequests(key)
	for i := range list {
		r := &list[i]
		if r.Type == typ && !t.Before(r.Created) && (r.Closed == nil || !t.After(*r.Closed)) {
			return r, err
		}
	}
	return nil, err
}

// remindConsider is the day of the reminder of the term «consider».
func remindConsider(term time.Time) time.Time { return subWorkingDays(term, 2) }

// RemindRequests sends the reminders that are due: 2 working days before
// the term «consider» and 5 days before the term «fulfill», each once.
func (s *Service) RemindRequests() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.requests()
	if err != nil {
		return err
	}
	now := s.now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	for i := range all {
		r := &all[i]
		if !r.Open() {
			continue
		}
		var due []events.Event
		for _, t := range []struct {
			term, date string
			back       func(time.Time) time.Time
		}{
			{TermConsider, r.Consider, remindConsider},
			{TermFulfil, r.Due, func(d time.Time) time.Time { return d.AddDate(0, 0, -5) }},
		} {
			if slices.Contains(r.Reminded, t.term) {
				continue
			}
			d, err := time.ParseInLocation(DateLayout, t.date, now.Location())
			if err != nil || today.Before(t.back(d)) {
				continue
			}
			r.Reminded = append(r.Reminded, t.term)
			due = append(due, events.Event{Event: events.DataRequestReminder, Level: events.LevelMedium,
				Data: map[string]any{"type": r.Type, "term": t.term, "date": t.date}})
		}
		if len(due) == 0 {
			continue
		}
		// The flags are kept first: a reminder is never sent twice.
		if err := s.putRequest(r); err != nil {
			return err
		}
		for _, e := range due {
			s.ev.Emit(e)
		}
	}
	return nil
}
