package privacy

// This file: the journal of data breaches (SPEC §27.10). Every fact of a
// breach is recorded, also one that needs no notification; the 72-hour
// countdown runs from when the controller learned of it. The journal
// records facts, decisions and terms: ALDAP notifies neither the
// authority nor the people.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// Decisions on notifying the authority and the people of a breach.
const (
	NotifyUndecided = "undecided"
	NotifyDone      = "notified"
	NotifyNot       = "not_notified"
)

// BreachCountdown is the term of a notification of the authority under
// the GDPR, counted from when the controller learned of the breach.
const BreachCountdown = 72 * time.Hour

// BreachRemindBefore is how much of the countdown is left when the one
// reminder of an open breach is sent.
const BreachRemindBefore = 24 * time.Hour

// Bounds of a breach record.
const (
	// MaxBreachText bounds the long texts, in characters.
	MaxBreachText = 4000
	// MaxBreachLine bounds the categories of data and of people.
	MaxBreachLine = 1000
	// MaxBreachPeople bounds the number of people.
	MaxBreachPeople = 100_000_000
)

// breachSkew is how far ahead of the clock of the core a time of
// learning may be: the clocks of the browser and of the core differ.
const breachSkew = 5 * time.Minute

// RuleBreachLog is the rule of data_deleted for the records of closed
// breaches past privacy.breach_log_days.
const RuleBreachLog = "breach_log_days"

// DeletedBreaches is the kind of data_deleted of those records.
const DeletedBreaches = "breaches"

// keyBreachPrefix keys the records of the journal in the bucket privacy.
const keyBreachPrefix = "breach/"

// ErrBreachClosed reports that the breach is closed already.
var ErrBreachClosed = errors.New("privacy: the breach is closed")

// BreachFacts are what an administrator records of a breach.
type BreachFacts struct {
	// What tells what happened.
	What string `json:"what"`
	// Found is when the controller learned of it; the countdown runs
	// from it.
	Found time.Time `json:"found"`
	// Data and Whose are the categories of data and of people.
	Data  string `json:"data"`
	Whose string `json:"whose"`
	// People is the number of people, or its estimate.
	People   int    `json:"people"`
	Effects  string `json:"effects"`
	Measures string `json:"measures"`
	// Authority and Subjects are the decisions on notifying the
	// authority and the people (NotifyUndecided, NotifyDone, NotifyNot);
	// Why explains them.
	Authority string `json:"authority"`
	Subjects  string `json:"subjects"`
	Why       string `json:"why"`
}

// Breach is a record of the journal.
type Breach struct {
	ID string `json:"id"`
	BreachFacts
	Created   time.Time  `json:"created"`
	CreatedBy string     `json:"created_by"`
	Updated   *time.Time `json:"updated,omitempty"`
	UpdatedBy string     `json:"updated_by,omitempty"`
	// Closed, ClosedBy and Summary describe the closing.
	Closed   *time.Time `json:"closed,omitempty"`
	ClosedBy string     `json:"closed_by,omitempty"`
	Summary  string     `json:"summary,omitempty"`
	// Reminded tells that the reminder before the end of the countdown
	// was sent.
	Reminded bool `json:"reminded,omitempty"`
}

// Open reports whether the breach is not closed.
func (b *Breach) Open() bool { return b.Closed == nil }

// Ends is when the 72-hour countdown ends.
func (b *Breach) Ends() time.Time { return b.Found.Add(BreachCountdown) }

// Overdue reports an open breach whose countdown ended at now.
func (b *Breach) Overdue(now time.Time) bool { return b.Open() && !now.Before(b.Ends()) }

// BreachEdit changes a breach: a nil field keeps its value.
type BreachEdit struct {
	What      *string    `json:"what,omitempty"`
	Found     *time.Time `json:"found,omitempty"`
	Data      *string    `json:"data,omitempty"`
	Whose     *string    `json:"whose,omitempty"`
	People    *int       `json:"people,omitempty"`
	Effects   *string    `json:"effects,omitempty"`
	Measures  *string    `json:"measures,omitempty"`
	Authority *string    `json:"authority,omitempty"`
	Subjects  *string    `json:"subjects,omitempty"`
	Why       *string    `json:"why,omitempty"`
}

// apply returns f with the set fields of e.
func (e *BreachEdit) apply(f BreachFacts) BreachFacts {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = *v
		}
	}
	set(&f.What, e.What)
	set(&f.Data, e.Data)
	set(&f.Whose, e.Whose)
	set(&f.Effects, e.Effects)
	set(&f.Measures, e.Measures)
	set(&f.Authority, e.Authority)
	set(&f.Subjects, e.Subjects)
	set(&f.Why, e.Why)
	if e.Found != nil {
		f.Found = *e.Found
	}
	if e.People != nil {
		f.People = *e.People
	}
	return f
}

// sameFacts reports equal facts.
func sameFacts(a, b *BreachFacts) bool {
	x, y := *a, *b
	x.Found, y.Found = time.Time{}, time.Time{}
	return x == y && a.Found.Equal(b.Found)
}

// cleanFacts checks the facts and returns them trimmed, with the
// undecided decisions filled in.
func cleanFacts(f BreachFacts, now time.Time) (BreachFacts, error) {
	var err error
	for _, t := range []struct {
		v     *string
		limit int
		what  string
	}{
		{&f.What, MaxBreachText, "what happened"}, {&f.Data, MaxBreachLine, "the data"},
		{&f.Whose, MaxBreachLine, "whose data"}, {&f.Effects, MaxBreachText, "the effects"},
		{&f.Measures, MaxBreachText, "the measures"}, {&f.Why, MaxBreachText, "the explanation"},
	} {
		if *t.v, err = cleanText(*t.v, t.limit, t.what); err != nil {
			return BreachFacts{}, err
		}
	}
	if strings.ContainsAny(f.Data+f.Whose, "\r\n") {
		return BreachFacts{}, fmt.Errorf("%w: the categories are one line each", ErrInvalid)
	}
	if f.What == "" {
		return BreachFacts{}, fmt.Errorf("%w: tell what happened", ErrInvalid)
	}
	switch {
	case f.Found.IsZero():
		return BreachFacts{}, fmt.Errorf("%w: tell when you learned of it", ErrInvalid)
	case f.Found.After(now.Add(breachSkew)):
		return BreachFacts{}, fmt.Errorf("%w: the time of learning is later than now", ErrInvalid)
	}
	f.Found = f.Found.UTC().Truncate(time.Minute)
	if f.People < 0 || f.People > MaxBreachPeople {
		return BreachFacts{}, fmt.Errorf("%w: the number of people must be 0-%d", ErrInvalid, MaxBreachPeople)
	}
	for _, d := range []*string{&f.Authority, &f.Subjects} {
		switch *d {
		case "":
			*d = NotifyUndecided
		case NotifyUndecided, NotifyDone, NotifyNot:
		default:
			return BreachFacts{}, fmt.Errorf("%w: decision %q", ErrInvalid, *d)
		}
	}
	return f, nil
}

func (s *Service) breaches() ([]Breach, error) {
	var out []Breach
	err := s.st.ForEach(store.BucketPrivacy, func(k string, raw []byte) error {
		if !strings.HasPrefix(k, keyBreachPrefix) {
			return nil
		}
		var b Breach
		if err := json.Unmarshal(raw, &b); err != nil {
			return fmt.Errorf("privacy: breaches: %w", store.ErrCorrupted)
		}
		out = append(out, b)
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Found.Equal(out[j].Found) {
			return out[i].Found.After(out[j].Found)
		}
		return out[i].ID < out[j].ID
	})
	return out, err
}

func (s *Service) breach(id string) (Breach, error) {
	if id == "" || strings.ContainsAny(id, "/") {
		return Breach{}, fmt.Errorf("breach %q: %w", id, ErrNotFound)
	}
	raw, err := s.st.Get(store.BucketPrivacy, keyBreachPrefix+id)
	if errors.Is(err, store.ErrNotFound) {
		return Breach{}, fmt.Errorf("breach %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return Breach{}, err
	}
	var b Breach
	if err := json.Unmarshal(raw, &b); err != nil {
		return Breach{}, fmt.Errorf("privacy: breaches: %w", store.ErrCorrupted)
	}
	return b, nil
}

func (s *Service) putBreach(b *Breach) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	defer s.changes.Add(1)
	return s.st.Put(store.BucketPrivacy, keyBreachPrefix+b.ID, raw)
}

func (s *Service) breachEvent(name, level, id, by string) {
	s.ev.Emit(events.Event{Event: name, Level: level, Data: map[string]any{"id": id, "by": by}})
}

// Breaches returns the journal, the latest learned first.
func (s *Service) Breaches() ([]Breach, error) { return s.breaches() }

// Breach returns one record.
func (s *Service) Breach(id string) (Breach, error) { return s.breach(id) }

// CreateBreach records a breach; breach_created goes to the notification
// channels without its content.
func (s *Service) CreateBreach(f BreachFacts, by string) (Breach, error) {
	now := s.now()
	f, err := cleanFacts(f, now)
	if err != nil {
		return Breach{}, err
	}
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return Breach{}, fmt.Errorf("privacy: breach: %w", err)
	}
	b := Breach{ID: hex.EncodeToString(id[:]), BreachFacts: f, Created: now.UTC().Truncate(time.Second), CreatedBy: by}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.putBreach(&b); err != nil {
		return Breach{}, err
	}
	s.breachEvent(events.BreachCreated, events.LevelHigh, b.ID, by)
	return b, nil
}

// UpdateBreach changes the facts of a breach, also of a closed one: a
// record is corrected. An edit that changes nothing writes nothing.
func (s *Service) UpdateBreach(id string, e BreachEdit, by string) (Breach, error) {
	return s.PatchBreach(id, e, nil, by)
}

// CloseBreach closes a breach with a summary, which is required.
func (s *Service) CloseBreach(id, summary, by string) (Breach, error) {
	return s.PatchBreach(id, BreachEdit{}, &summary, by)
}

// PatchBreach changes the facts of a breach and, with a summary, closes
// it in the same write: nothing changes when either part is refused.
func (s *Service) PatchBreach(id string, e BreachEdit, summary *string, by string) (Breach, error) {
	var sum string
	if summary != nil {
		var err error
		if sum, err = cleanText(*summary, MaxBreachText, "the summary"); err != nil {
			return Breach{}, err
		}
		if sum == "" {
			return Breach{}, fmt.Errorf("%w: a summary is required", ErrInvalid)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, err := s.breach(id)
	if err != nil {
		return Breach{}, err
	}
	if summary != nil && !b.Open() {
		return Breach{}, ErrBreachClosed
	}
	now := s.now()
	f, err := cleanFacts(e.apply(b.BreachFacts), now)
	if err != nil {
		return Breach{}, err
	}
	changed := !sameFacts(&f, &b.BreachFacts)
	if !changed && summary == nil {
		return b, nil
	}
	at := now.UTC().Truncate(time.Second)
	if changed {
		if !f.Found.Equal(b.Found) && b.Open() && now.Before(f.Found.Add(BreachCountdown-BreachRemindBefore)) {
			// A later time of learning moves the countdown: the reminder
			// is due again.
			b.Reminded = false
		}
		b.BreachFacts, b.Updated, b.UpdatedBy = f, &at, by
	}
	if summary != nil {
		b.Closed, b.ClosedBy, b.Summary = &at, by, sum
	}
	if err := s.putBreach(&b); err != nil {
		return Breach{}, err
	}
	if changed {
		s.breachEvent(events.BreachUpdated, events.LevelMedium, b.ID, by)
	}
	if summary != nil {
		s.breachEvent(events.BreachClosed, events.LevelMedium, b.ID, by)
	}
	return b, nil
}

// RemindBreaches sends breach_reminder once for every open breach with
// less than BreachRemindBefore left of its countdown. It is called every
// hour.
func (s *Service) RemindBreaches() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.breaches()
	if err != nil {
		return err
	}
	now := s.now()
	for i := range all {
		b := &all[i]
		if !b.Open() || b.Reminded || now.Before(b.Ends().Add(-BreachRemindBefore)) || !now.Before(b.Ends()) {
			continue
		}
		b.Reminded = true
		// The flag is kept first: a reminder is never sent twice.
		if err := s.putBreach(b); err != nil {
			return err
		}
		s.ev.Emit(events.Event{Event: events.BreachReminder, Level: events.LevelHigh,
			Data: map[string]any{"id": b.ID, "ends": b.Ends().UTC().Format(time.RFC3339)}})
	}
	return nil
}

// pruneBreaches deletes the records of breaches closed longer than
// privacy.breach_log_days ago.
func (s *Service) pruneBreaches(now time.Time, days int) (int, error) {
	all, err := s.breaches()
	if err != nil {
		return 0, err
	}
	cut := now.AddDate(0, 0, -days)
	n := 0
	for i := range all {
		b := &all[i]
		if b.Closed == nil || !b.Closed.Before(cut) {
			continue
		}
		if err := s.st.Delete(store.BucketPrivacy, keyBreachPrefix+b.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return n, err
		}
		n++
	}
	return n, nil
}
