package privacy

// This file: the compliance page (SPEC §27.8): what the administrator
// fills in or confirms, with its state. A gap is a warning; nothing is
// blocked by it.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"aldap/internal/store"
)

// Items of the compliance page, in their order.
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

// Reasons of the item CheckLogs (SPEC §47.6).
const (
	// ReasonShortTerm: the events are kept for less than a year, or not at
	// all.
	ReasonShortTerm = "short_term"
	// ReasonNoReceiver: no copy of the events goes to another system.
	ReasonNoReceiver = "no_receiver"
)

// States of an item.
const (
	// StateDone: filled in or confirmed.
	StateDone = "done"
	// StateAction: a gap the administrator closes.
	StateAction = "action"
	// StateUnmarked: the administrator has not confirmed it yet.
	StateUnmarked = "unmarked"
)

// keyBackupMark keeps the mark of the administrator that the store is
// backed up.
const keyBackupMark = "compliance/backup"

// TermCount counts the open requests whose term of one kind runs out:
// Term is TermConsider or TermFulfil, Date the nearest (DateLayout), Late
// tells that it passed.
type TermCount struct {
	Term  string `json:"term"`
	Count int    `json:"count"`
	Date  string `json:"date"`
	Late  bool   `json:"late,omitempty"`
}

// Mark is a confirmation of the administrator.
type Mark struct {
	At time.Time `json:"at"`
	By string    `json:"by"`
}

// ComplianceItem is one item of the page. The fields after State explain
// it; each item fills its own.
type ComplianceItem struct {
	ID    string `json:"id"`
	State string `json:"state"`
	// Missing names the values not set (CheckController).
	Missing []string `json:"missing,omitempty"`
	// Published tells whether a version of the notice is published
	// (CheckNotice, CheckRead) and Reasons why it is out of date
	// (CheckNotice); Reasons also tells what the logs lack (CheckLogs).
	Published bool     `json:"published,omitempty"`
	Reasons   []string `json:"reasons,omitempty"`
	// Terms are the retention terms in force, in days (CheckTerms).
	Terms map[string]int `json:"terms,omitempty"`
	// Exported is the last export of the register (CheckRegister).
	Exported *time.Time `json:"exported,omitempty"`
	// Requests counts the open requests whose term runs out
	// (CheckRequests).
	Requests []TermCount `json:"requests,omitempty"`
	// Marked is the confirmation of a backup (CheckBackup).
	Marked *Mark `json:"marked,omitempty"`
	// Scheduled tells that the core writes scheduled copies of the store
	// ([store.backup]); LastBackup is the last successful one
	// (CheckBackup).
	Scheduled  bool       `json:"scheduled,omitempty"`
	LastBackup *time.Time `json:"last_backup,omitempty"`
	// Overdue counts the open breaches whose countdown ended
	// (CheckBreaches).
	Overdue int `json:"overdue,omitempty"`
	// Closed counts the recipients that get nothing for want of a place
	// (CheckRecipients), Unread the people with access who have not read the
	// version in force (CheckRead).
	Closed int `json:"closed,omitempty"`
	Unread int `json:"unread,omitempty"`
}

// ComplianceBasis is what the page takes from outside the section.
type ComplianceBasis struct {
	RegisterBasis
	// BreachedCheck tells that new passwords are compared with a list of
	// breached ones (vault.policy).
	BreachedCheck bool
	// Backup is the state of the scheduled copies of the store.
	Backup BackupState
	// ShortLogs tells that the events are kept for less than a year,
	// Forwarded that they go to another system too.
	ShortLogs, Forwarded bool
	// Closed counts the recipients of data without a place (SPEC §47.5).
	Closed int
	// Readers are the people with access.
	Readers []Reader
}

// BackupState is what the compliance page takes of the scheduled copies
// of the store (SPEC §16.1).
type BackupState struct {
	// On: [store.backup] is configured.
	On bool
	// Last is the last successful copy; nil while there is none.
	Last *time.Time
	// Stale: the last successful copy is older than twice the interval.
	Stale bool
}

// Compliance returns the items of the page.
func (s *Service) Compliance(ctx context.Context, cb ComplianceBasis) ([]ComplianceItem, error) {
	notice, err := s.Notice(ctx)
	if err != nil {
		return nil, err
	}
	t, err := s.Terms()
	if err != nil {
		return nil, err
	}
	out := make([]ComplianceItem, 0, 11)

	out = append(out, gap(ComplianceItem{ID: CheckController, Missing: notice.Missing}, len(notice.Missing) > 0))

	it := ComplianceItem{ID: CheckNotice, Published: notice.Current != nil, Reasons: notice.Reasons}
	out = append(out, gap(it, notice.Current == nil || notice.Stale))

	out = append(out, ComplianceItem{ID: CheckTerms, State: StateDone, Terms: map[string]int{
		"grace_days": t.GraceDays, "anonymise_after_days": t.AnonymiseAfterDays,
		"copy_available_days": t.CopyAvailableDays, "breach_log_days": t.BreachLogDays, "signin_history_days": t.SigninHistoryDays,
		"change_values_days": t.ChangeValuesDays,
	}})

	if s.config().Mode != ModeProxy {
		// In proxy mode nobody sets a password here.
		out = append(out, gap(ComplianceItem{ID: CheckBreached}, !cb.BreachedCheck))
	}

	in, err := s.registerInputsOf(ctx, cb.RegisterBasis)
	if err != nil {
		return nil, err
	}
	exp, err := s.RegisterExported()
	if err != nil {
		return nil, err
	}
	it = ComplianceItem{ID: CheckRegister}
	if exp != nil {
		it.Exported = &exp.At
	}
	out = append(out, gap(it, exp == nil || exp.Sum != in.sum()))

	terms, err := s.runningOut()
	if err != nil {
		return nil, err
	}
	out = append(out, gap(ComplianceItem{ID: CheckRequests, Requests: terms}, len(terms) > 0))

	mark, err := s.BackupMark()
	if err != nil {
		return nil, err
	}
	switch {
	case cb.Backup.On:
		// The scheduled copies mark the item themselves; a stale one
		// is a gap.
		it = gap(ComplianceItem{ID: CheckBackup, Scheduled: true, LastBackup: cb.Backup.Last}, cb.Backup.Stale)
	case mark != nil:
		it = ComplianceItem{ID: CheckBackup, State: StateDone, Marked: mark}
	default:
		it = ComplianceItem{ID: CheckBackup, State: StateUnmarked}
	}
	out = append(out, it)

	breaches, err := s.breaches()
	if err != nil {
		return nil, err
	}
	now := s.now()
	it = ComplianceItem{ID: CheckBreaches}
	for i := range breaches {
		if breaches[i].Overdue(now) {
			it.Overdue++
		}
	}
	out = append(out, gap(it, it.Overdue > 0), gap(ComplianceItem{ID: CheckRecipients, Closed: cb.Closed}, cb.Closed > 0))

	unread, err := s.Unread(cb.Readers)
	if err != nil {
		return nil, err
	}
	out = append(out, gap(ComplianceItem{ID: CheckRead, Published: notice.Current != nil, Unread: len(unread)}, notice.Current == nil || len(unread) > 0))

	it = ComplianceItem{ID: CheckLogs}
	if cb.ShortLogs {
		it.Reasons = append(it.Reasons, ReasonShortTerm)
	}
	if !cb.Forwarded {
		it.Reasons = append(it.Reasons, ReasonNoReceiver)
	}
	return append(out, gap(it, len(it.Reasons) > 0)), nil
}

// gap sets the state of an item.
func gap(it ComplianceItem, open bool) ComplianceItem {
	it.State = StateDone
	if open {
		it.State = StateAction
	}
	return it
}

// runningOut counts the open requests whose reminder of a term was due:
// 2 working days before «consider», 5 days before «fulfill», or later.
func (s *Service) runningOut() ([]TermCount, error) {
	all, err := s.requests()
	if err != nil {
		return nil, err
	}
	now := s.now()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	counts := map[string]*TermCount{}
	var order []string
	for i := range all {
		r := &all[i]
		if !r.Open() {
			continue
		}
		// The term that comes first and is not passed by the other one:
		// a request considered late is still to be fulfilled.
		for _, t := range []struct {
			term, date string
			back       func(time.Time) time.Time
		}{
			{TermConsider, r.Consider, func(d time.Time) time.Time { return subWorkingDays(d, 2) }},
			{TermFulfil, r.Due, func(d time.Time) time.Time { return d.AddDate(0, 0, -5) }},
		} {
			d, err := time.ParseInLocation(DateLayout, t.date, now.Location())
			if err != nil || today.Before(t.back(d)) {
				continue
			}
			c, ok := counts[t.term]
			if !ok {
				c = &TermCount{Term: t.term, Date: t.date}
				counts[t.term] = c
				order = append(order, t.term)
			}
			c.Count++
			if t.date < c.Date {
				c.Date = t.date
			}
			break
		}
	}
	out := make([]TermCount, 0, len(order))
	for _, term := range []string{TermConsider, TermFulfil} {
		if c, ok := counts[term]; ok {
			d, _ := time.ParseInLocation(DateLayout, c.Date, now.Location()) //nolint:errcheck // parsed above
			c.Late = d.Before(today)
			out = append(out, *c)
		}
	}
	return out, nil
}

// BackupMark returns the confirmation that the store is backed up; nil
// when there is none.
func (s *Service) BackupMark() (*Mark, error) {
	raw, err := s.st.Get(store.BucketPrivacy, keyBackupMark)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Mark
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("privacy: compliance: %w", store.ErrCorrupted)
	}
	return &m, nil
}

// MarkBackup records that the administrator made sure the store is
// backed up: the application cannot see it.
func (s *Service) MarkBackup(by string) (Mark, error) {
	m := Mark{At: s.now().UTC().Truncate(time.Second), By: by}
	raw, err := json.Marshal(m)
	if err != nil {
		return Mark{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return m, s.st.Put(store.BucketPrivacy, keyBackupMark, raw)
}
