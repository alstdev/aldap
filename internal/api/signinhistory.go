package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/events"
	"aldap/internal/signin"
)

// SigninHistory is the sign-in history of the core (SPEC §38.5).
type SigninHistory interface {
	// PrepareSignins completes a selection by a person with the other
	// names of the account and their hashes; it records the selection
	// in the log of actions with personal data of the account.
	PrepareSignins(ctx context.Context, q signin.Query) (signin.Query, error)
	// FindSignins answers q from the history kept in the store; kept is
	// false without one (no [store], the store locked,
	// privacy.signin_history_days = 0): the buffer of events answers
	// then.
	FindSignins(q signin.Query) (recs []events.Record, kept bool, err error)
}

// EventsSourceHeader names where the answer of a selection of sign-ins
// comes from: EventsFromHistory or EventsFromBuffer.
const EventsSourceHeader = "ALDAP-Events-Source"

// Sources of a selection of sign-ins.
const (
	EventsFromHistory = "history"
	EventsFromBuffer  = "buffer"
)

// maxSigninText bounds the account and the application of a selection.
const maxSigninText = 256

// errSinceSeq is the answer to a sequence number in since.
const errSinceSeq = "since takes a time (RFC 3339) or a duration back from now, such as 24h or 7d; the sequence number of an event is after"

// eventQuery is a query of GET /v1/events: the records of the buffer
// after a sequence number, or a selection of sign-ins.
type eventQuery struct {
	after uint64
	limit int
	types map[string]bool
	// signin is set for a selection of sign-ins.
	signin *signin.Query
}

// parseEventQuery reads the parameters of GET /v1/events; the error is
// the text of the answer 400.
func parseEventQuery(r *http.Request, now time.Time) (eventQuery, string) {
	v := r.URL.Query()
	q := eventQuery{limit: defaultEventLimit, types: eventFilter(r)}
	if s := v.Get("after"); s != "" {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return q, "after must be a sequence number"
		}
		q.after = n
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxEventLimit {
			return q, fmt.Sprintf("limit must be 1–%d", maxEventLimit)
		}
		q.limit = n
	}
	sq, given, msg := parseSigninQuery(v, now)
	if msg != "" {
		return q, msg
	}
	if !given {
		return q, ""
	}
	if v.Has("after") {
		return q, "after takes the events of the buffer after a sequence number; it does not go with account, address, app, result, since or until"
	}
	for t := range q.types {
		if !slices.Contains(signin.Kinds, t) {
			return q, "types of a selection of sign-ins are " + strings.Join(signin.Kinds, ", ")
		}
		sq.Types = append(sq.Types, t)
	}
	slices.Sort(sq.Types)
	sq.Limit = q.limit
	q.signin = &sq
	return q, ""
}

// parseSigninQuery reads the selection of sign-ins: account, address,
// app, result, since and until; given reports any of them.
func parseSigninQuery(v map[string][]string, now time.Time) (q signin.Query, given bool, msg string) {
	get := func(k string) string {
		if s := v[k]; len(s) > 0 {
			given = true
			return strings.TrimSpace(s[0])
		}
		return ""
	}
	if a := get("account"); a != "" {
		if len(a) > maxSigninText {
			return q, given, "account is too long"
		}
		q.Accounts = []string{a}
	}
	if a := get("address"); a != "" {
		p, err := parseAddress(a)
		if err != nil {
			return q, given, "address must be an IP address or a network such as 192.0.2.0/24"
		}
		q.Address = p
	}
	if a := get("app"); a != "" {
		if len(a) > maxSigninText {
			return q, given, "app is too long"
		}
		q.App = a
	}
	if a := get("result"); a != "" {
		if !slices.Contains(signin.Results, a) {
			return q, given, "result must be one of " + strings.Join(signin.Results, ", ")
		}
		q.Result = a
	}
	var err error
	if a := get("since"); a != "" {
		if _, e := strconv.ParseUint(a, 10, 64); e == nil {
			return q, given, errSinceSeq
		}
		if q.Since, err = ParseEventTime(a, now); err != nil {
			return q, given, "since must be a time (RFC 3339) or a duration back from now, such as 24h or 7d"
		}
	}
	if a := get("until"); a != "" {
		if q.Until, err = ParseEventTime(a, now); err != nil {
			return q, given, "until must be a time (RFC 3339) or a duration back from now, such as 24h or 7d"
		}
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return q, given, "since must be before until"
	}
	return q, given, ""
}

// maxEventAge bounds a duration back from now: ten years.
const maxEventAge = 3650 * 24 * time.Hour

// ParseEventTime reads a time of a selection: RFC 3339, or a duration
// back from now as Go writes it (90m, 24h) or in days (7d).
func ParseEventTime(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	var d time.Duration
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.Atoi(n)
		if err != nil || days < 0 {
			return time.Time{}, fmt.Errorf("%q: not a time", s)
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		var err error
		if d, err = time.ParseDuration(s); err != nil {
			return time.Time{}, fmt.Errorf("%q: not a time", s)
		}
	}
	if d < 0 || d > maxEventAge {
		return time.Time{}, fmt.Errorf("%q: not a time", s)
	}
	return now.Add(-d).UTC(), nil
}

// parseAddress reads one address or a network.
func parseAddress(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// signinsFromBuffer answers a selection from the buffer of events: the
// newest q.Limit records, oldest first.
func (s *Server) signinsFromBuffer(q *signin.Query) []events.Record {
	out := []events.Record{}
	s.o.Bus.Each(0, func(rec events.Record) bool {
		if q.Match(&rec) {
			out = append(out, rec)
			if len(out) > q.Limit {
				out = out[1:]
			}
		}
		return true
	})
	return out
}

// handleSignins answers a selection of sign-ins: from the history kept
// in the store, else from the buffer of events.
func (s *Server) handleSignins(w http.ResponseWriter, r *http.Request, q *signin.Query) {
	if s.o.SigninHistory != nil {
		var err error
		if *q, err = s.o.SigninHistory.PrepareSignins(r.Context(), *q); err != nil {
			vaultError(w, err)
			return
		}
		recs, kept, err := s.o.SigninHistory.FindSignins(*q)
		if err != nil {
			vaultError(w, err)
			return
		}
		if kept {
			if recs == nil {
				recs = []events.Record{}
			}
			w.Header().Set(EventsSourceHeader, EventsFromHistory)
			writeJSON(w, http.StatusOK, recs)
			return
		}
	}
	w.Header().Set(EventsSourceHeader, EventsFromBuffer)
	writeJSON(w, http.StatusOK, s.signinsFromBuffer(q))
}
