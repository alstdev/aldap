package privacy

import "time"

// This file: the open requests and breaches whose reminder was due. A
// reminder comes once; until the request is answered or the breach closed
// the console keeps telling of the term (SPEC §27.4, §27.10).

// NearTerms are the open records of one kind whose term is near or over.
type NearTerms struct {
	Count int
	// Since is when the first of them came near its term.
	Since time.Time
	// Next is the earliest of their terms.
	Next time.Time
}

// openTerm is the first term of an open record: when it comes near and when
// it ends.
type openTerm struct{ near, ends time.Time }

// openTerms are the terms of the open records, kept until a record changes:
// the console asks for them with every page.
type openTerms struct {
	change             uint64
	requests, breaches []openTerm
}

// Near returns the open requests and the open breaches whose term is near
// or over.
func (s *Service) Near() (requests, breaches NearTerms, err error) {
	open := s.open.Load()
	// The number is read before the records: a change that comes while they
	// are read leaves a list that is old already.
	if change := s.changes.Load(); open == nil || open.change != change {
		if open, err = s.readOpenTerms(); err != nil {
			return NearTerms{}, NearTerms{}, err
		}
		open.change = change
		s.open.Store(open)
	}
	now := s.now()
	return nearOf(open.requests, now), nearOf(open.breaches, now), nil
}

func (s *Service) readOpenTerms() (*openTerms, error) {
	out := &openTerms{}
	reqs, err := s.requests()
	if err != nil {
		return nil, err
	}
	loc := s.now().Location()
	for i := range reqs {
		if !reqs[i].Open() {
			continue
		}
		ends, err := time.ParseInLocation(DateLayout, reqs[i].Consider, loc)
		if err != nil {
			continue
		}
		out.requests = append(out.requests, openTerm{near: remindConsider(ends), ends: ends})
	}
	breaches, err := s.breaches()
	if err != nil {
		return nil, err
	}
	for i := range breaches {
		if b := &breaches[i]; b.Open() {
			out.breaches = append(out.breaches, openTerm{near: b.Ends().Add(-BreachRemindBefore), ends: b.Ends()})
		}
	}
	return out, nil
}

func nearOf(open []openTerm, now time.Time) NearTerms {
	var out NearTerms
	for _, t := range open {
		if now.Before(t.near) {
			continue
		}
		if out.Count == 0 || t.near.Before(out.Since) {
			out.Since = t.near
		}
		if out.Count == 0 || t.ends.Before(out.Next) {
			out.Next = t.ends
		}
		out.Count++
	}
	return out
}
