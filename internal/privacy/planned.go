package privacy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"aldap/internal/events"
	"aldap/internal/store"
)

// This file: the retention terms and the planned deletion (SPEC §27.5).
// The section keeps, for every account that lost access, when and why it
// lost it. It plans the deletion of the secrets after the grace period
// and the anonymisation after its term, runs them in one pass a day,
// holds a pass over privacy.mass_guard accounts until an administrator
// confirms its list, and lets an administrator postpone a step. What the
// records of an account are outside the section is the caller's
// (Executor); the section deletes its own records itself.

// Causes of a planned deletion.
const (
	// CauseAccess: the access was closed — the account was disabled, its
	// term ended or it left the selections of every profile.
	CauseAccess = "access"
	// CauseMarked: the user was marked for deletion in the own directory.
	CauseMarked = "marked"
)

// Steps of a planned deletion.
const (
	// StepSecrets deletes the own password with its history and NT hash,
	// the 2FA secret, the password links and the sign-in counters.
	StepSecrets = "secrets"
	// StepAnonymise deletes everything that identifies the person.
	StepAnonymise = "anonymise"
)

// Rules of data_deleted and data_anonymised.
const (
	RuleGrace     = "grace_days"
	RuleAnonymise = "anonymise_after_days"
	// RuleRetention: the end of the year of the record plus 12 months.
	RuleRetention = "retention"
	// RuleNTHash: the account left the group of [vault.nt_hash], or the
	// setting was turned off.
	RuleNTHash = "nt_hash"
	// RuleLeftSelection: an account without traces of activity left every
	// copy of the directory and the selection of administrators (SPEC
	// §32.3).
	RuleLeftSelection = "left_selection"
	// RuleSigninHistory: older than privacy.signin_history_days (SPEC
	// §38.5); with 0 every record.
	RuleSigninHistory = "signin_history_days"
	// RuleChangeValues: older than privacy.change_values_days (SPEC
	// §42.3); with 0 every record.
	RuleChangeValues = "change_values_days"
	// RuleBrowserIdle: a browser without sign-ins for
	// [trusted_browsers] idle (SPEC §39.10).
	RuleBrowserIdle = "browser_idle"
)

// Kinds of data_deleted and data_anonymised.
const (
	DeletedSecrets  = "secrets"
	DeletedLog      = "log"
	DeletedRequests = "requests"
	DeletedHistory  = "history"
	DeletedGroup    = "group"
	DeletedNTHash   = "nt_hash"
	// DeletedSigninHistory counts the records of the sign-in history.
	DeletedSigninHistory = "signin_history"
	// DeletedEventsFile counts the files of [events.file].
	DeletedEventsFile = "events_file"
	// DeletedChangeValues counts the records of the log of values.
	DeletedChangeValues = "change_values"
	// DeletedBrowsers counts the trusted browsers without sign-ins.
	DeletedBrowsers = "browsers"
	// DeletedAccounts counts the accounts whose records left the store
	// by RuleLeftSelection.
	DeletedAccounts   = "accounts"
	AnonymisedAccount = "account"
)

// What of the log entries of a deletion.
const (
	DeleteSecrets   = "secrets"
	DeleteAnonymise = "anonymise"
)

// PassHour is the hour of local time the pass of deletion runs at.
const PassHour = 3

// PlannedDays is how far ahead the console shows the planned deletion.
const PlannedDays = 7

// MaxReason bounds the reason of a postponement.
const MaxReason = 1000

// Errors of the planned deletion.
var (
	// ErrHeldChanged: no pass is held, or the list held is not the one
	// the confirmation was made for.
	ErrHeldChanged = errors.New("privacy: the held list of deletion changed; check it again")
	// ErrCopiesStale: the copies of the directory are not current, so it
	// is not known who has the access back.
	ErrCopiesStale = errors.New("the copies of the directory are not current, so it is not known who has the access back: nothing was deleted; try again later")
)

// Record keys of the bucket planned_deletion besides the account keys.
const (
	keyHeld     = "~held"
	keyNotified = "~notified"
	// keyTracked keeps when Track last saw every account without access.
	keyTracked = "~tracked"
)

// Lost is an account without access as the caller sees it now.
type Lost struct {
	Key, Account, Name, DirID string
	Cause                     string
	// Since is when the access was lost, when the caller knows it; zero:
	// the first pass that sees the account. A Since before the previous
	// complete Track, when the account had access, counts from that
	// Track. A later Since starts the count again; an earlier one is
	// ignored once the count runs.
	Since time.Time
	// Secrets reports that the account has secrets to delete.
	Secrets bool
	// Waits: it is not known whether the account lost its access (SPEC
	// §50.2, rule 9). No count starts; one that runs goes on, and its
	// steps wait.
	Waits bool
}

// Postponement is a step put off by an administrator.
type Postponement struct {
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
	By     string    `json:"by"`
	At     time.Time `json:"at"`
}

// lostRecord is the value of an account in the bucket planned_deletion.
type lostRecord struct {
	Account   string        `json:"account,omitempty"`
	Name      string        `json:"name,omitempty"`
	DirID     string        `json:"dir_id,omitempty"`
	Cause     string        `json:"cause"`
	Since     time.Time     `json:"since"`
	Secrets   bool          `json:"secrets,omitempty"`
	Waits     bool          `json:"waits,omitempty"`
	Postponed *Postponement `json:"postponed,omitempty"`
}

// heldRecord is a pass held over privacy.mass_guard accounts.
type heldRecord struct {
	At    time.Time `json:"at"`
	Keys  []string  `json:"keys"`
	Token string    `json:"token"`
}

// Planned is the next step of one account.
type Planned struct {
	// ID is the account key.
	ID      string `json:"id"`
	Account string `json:"account,omitempty"`
	Name    string `json:"name,omitempty"`
	DirID   string `json:"dir_id,omitempty"`
	Cause   string `json:"cause"`
	// Since is when the access was lost or the user marked.
	Since time.Time `json:"since"`
	Step  string    `json:"step"`
	// Days is the term the step follows; Rule names it.
	Days int    `json:"days"`
	Rule string `json:"rule"`
	// Due is when the term ends (or the postponement); At is the pass
	// that runs the step.
	Due time.Time `json:"due"`
	At  time.Time `json:"at"`
	// Waits: an entry with a name of the account has no identifier, or its
	// own stands in two directories. The step waits until it is known
	// whether the account is gone.
	Waits     bool          `json:"waits,omitempty"`
	Postponed *Postponement `json:"postponed,omitempty"`
}

// Held is a pass of deletion that waits for an administrator.
type Held struct {
	Count int       `json:"count"`
	Token string    `json:"token"`
	At    time.Time `json:"at"`
	Items []Planned `json:"items"`
}

// PlannedView is what the console shows: the steps of the next
// PlannedDays days, a held pass and the bounds of the actions.
type PlannedView struct {
	Items       []Planned `json:"items"`
	Held        *Held     `json:"held,omitempty"`
	Next        time.Time `json:"next"`
	PostponeMax int       `json:"postpone_max_days"`
	MassGuard   int       `json:"mass_guard"`
}

// PassResult reports a pass of deletion.
type PassResult struct {
	// Held is the number of accounts of a held pass (0: not held).
	Held int
	// Secrets and Anonymised count the accounts the pass changed; Log,
	// Requests and Breaches the records deleted by the retention terms.
	Secrets, Anonymised, Log, Requests, Breaches int
	// Skipped counts steps not run: an error, or an open request of the
	// person waits for its answer.
	Skipped int
}

// Deleted reports whether the pass deleted anything.
func (r PassResult) Deleted() bool {
	return r.Secrets+r.Anonymised+r.Log+r.Requests+r.Breaches > 0
}

// Executor deletes what the section does not keep itself.
type Executor interface {
	// LostAccess reports whether the account still has no access: nothing
	// of a person who got it back is deleted.
	LostAccess(ctx context.Context, p Planned) (bool, error)
	// DeleteSecrets deletes the own password with its history and NT
	// hash, the 2FA secret, the password links and the sign-in counters
	// of the account.
	DeleteSecrets(ctx context.Context, p Planned) error
	// Anonymise deletes everything of the account that identifies the
	// person outside the section: its records in the store and, in
	// standalone, the entry of the own directory.
	Anonymise(ctx context.Context, p Planned) error
}

// NextPass returns the first pass of deletion at or after t: PassHour of
// local time.
func NextPass(t time.Time) time.Time {
	p := time.Date(t.Year(), t.Month(), t.Day(), PassHour, 0, 0, 0, t.Location())
	if p.Before(t) {
		p = time.Date(t.Year(), t.Month(), t.Day()+1, PassHour, 0, 0, 0, t.Location())
	}
	return p
}

// RetentionCut returns the oldest time a record kept until the end of
// its year plus 12 months may have at now: the start of the previous
// year. A record of 2026 is deleted on 1 January 2028. The years are those
// of UTC, like the times of the records and of the seals: the check of a
// log and its deletion agree whatever the time zone of the server is.
func RetentionCut(now time.Time) time.Time {
	return time.Date(now.UTC().Year()-1, time.January, 1, 0, 0, 0, 0, time.UTC)
}

// DeletionTerms returns grace_days and anonymise_after_days as the
// deletion follows them: those of the version in force, or of the
// settings while none is published (SPEC §27.2).
func (s *Service) DeletionTerms() (grace, anonymise int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.deletionTerms()
}

// deletionTerms is DeletionTerms; the caller holds mu.
func (s *Service) deletionTerms() (grace, anonymise int, err error) {
	t, err := s.Terms()
	if err != nil {
		return 0, 0, err
	}
	grace, anonymise = t.GraceDays, t.AnonymiseAfterDays
	cur, err := s.current()
	if err != nil {
		return 0, 0, err
	}
	if cur != nil {
		if cur.Inputs.GraceDays > 0 {
			grace = cur.Inputs.GraceDays
		}
		if cur.Inputs.AnonymiseAfterDays > 0 {
			anonymise = cur.Inputs.AnonymiseAfterDays
		}
	}
	return grace, anonymise, nil
}

// lostRecords reads the accounts of the bucket planned_deletion.
func (s *Service) lostRecords() (map[string]lostRecord, error) {
	out := map[string]lostRecord{}
	err := s.st.ForEach(store.BucketPlannedDeletion, func(k string, v []byte) error {
		if strings.HasPrefix(k, "~") {
			return nil
		}
		var r lostRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("privacy: planned deletion: %w", store.ErrCorrupted)
		}
		out[k] = r
		return nil
	})
	return out, err
}

// timeOf reads a time kept under a record key of the section; zero when
// none is kept.
func (s *Service) timeOf(key string) (time.Time, error) {
	raw, err := s.st.Get(store.BucketPlannedDeletion, key)
	if errors.Is(err, store.ErrNotFound) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	var t time.Time
	if err := json.Unmarshal(raw, &t); err != nil {
		return time.Time{}, fmt.Errorf("privacy: planned deletion: %w", store.ErrCorrupted)
	}
	return t, nil
}

func (s *Service) putTime(key string, t time.Time) error {
	raw, err := json.Marshal(t.UTC())
	if err != nil {
		return err
	}
	return s.st.Put(store.BucketPlannedDeletion, key, raw)
}

// tracked is when Track last saw every account without access; zero
// before the first time.
func (s *Service) tracked() (time.Time, error) { return s.timeOf(keyTracked) }

// trackOne returns the record of l: r when known (ok), with a count
// started at now, at l.Since, or at floor when l.Since is earlier.
func trackOne(r lostRecord, ok bool, l *Lost, now, floor time.Time) lostRecord {
	next := r
	fresh := !ok || r.Cause != l.Cause
	switch {
	case !ok:
		next = lostRecord{Cause: l.Cause, Since: now}
	case r.Cause != l.Cause:
		next.Cause, next.Since, next.Postponed = l.Cause, now, nil
	}
	// A start the caller knows replaces the first observation and an
	// earlier start (the access was given back and lost again); an
	// earlier one does not shorten a count already running.
	if !l.Since.IsZero() && (fresh || l.Since.After(next.Since)) {
		next.Since = l.Since
		if fresh && next.Since.Before(floor) {
			next.Since = floor
		}
	}
	if l.Account != "" {
		next.Account, next.Name = l.Account, l.Name
	}
	if l.DirID != "" {
		next.DirID = l.DirID
	}
	next.Secrets, next.Waits = l.Secrets, false
	return next
}

func (s *Service) putLost(key string, r *lostRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.st.Put(store.BucketPlannedDeletion, key, raw)
}

// Track records the accounts without access. A new account starts its
// count at l.Since or now; a known one keeps its start unless the caller
// knows the time or the cause changed. With complete, the caller lists
// every account without access, and an account it no longer lists got
// its access back: its count ends and nothing is deleted. An account that
// Waits keeps its record as it is. It returns how many counts started and
// ended.
func (s *Service) Track(lost []Lost, complete bool) (started, ended int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, err := s.lostRecords()
	if err != nil {
		return 0, 0, err
	}
	now := s.now()
	// An account first found without access had it at the previous
	// complete check: a start before it (an end of term set in the past)
	// is moved to it, so that the grace period is never shortened.
	floor, err := s.tracked()
	if err != nil {
		return 0, 0, err
	}
	seen := map[string]bool{}
	for i := range lost {
		l := &lost[i]
		if l.Key == "" || strings.HasPrefix(l.Key, "~") || seen[l.Key] {
			continue
		}
		seen[l.Key] = true
		r, ok := recs[l.Key]
		switch {
		case l.Waits && (!ok || r.Waits):
			continue
		case !ok:
			started++
		}
		next := r
		if next.Waits = true; !l.Waits {
			next = trackOne(r, ok, l, now, floor)
		}
		if ok && sameLost(&r, &next) {
			continue
		}
		if err := s.putLost(l.Key, &next); err != nil {
			return started, ended, err
		}
	}
	if !complete {
		return started, ended, nil
	}
	if err := s.putTime(keyTracked, now); err != nil {
		return started, ended, err
	}
	ended, err = s.endCounts(recs, seen)
	return started, ended, err
}

// endCounts ends the count of every account without a place in the list: its
// access is back. It returns how many ended.
func (s *Service) endCounts(recs map[string]lostRecord, seen map[string]bool) (int, error) {
	n := 0
	for k := range recs {
		if seen[k] {
			continue
		}
		if err := s.st.Delete(store.BucketPlannedDeletion, k); err != nil && !errors.Is(err, store.ErrNotFound) {
			return n, err
		}
		n++
	}
	return n, nil
}

func sameLost(a, b *lostRecord) bool {
	return a.Account == b.Account && a.Name == b.Name && a.DirID == b.DirID && a.Cause == b.Cause &&
		a.Since.Equal(b.Since) && a.Secrets == b.Secrets && a.Waits == b.Waits && a.Postponed == b.Postponed
}

// step returns the next step of an account.
func step(key string, r *lostRecord, grace, anonymise int) Planned {
	p := Planned{ID: key, Account: r.Account, Name: r.Name, DirID: r.DirID, Cause: r.Cause, Since: r.Since, Waits: r.Waits, Postponed: r.Postponed}
	switch {
	case r.Cause == CauseMarked:
		p.Step, p.Days, p.Rule = StepAnonymise, grace, RuleGrace
	case r.Secrets:
		p.Step, p.Days, p.Rule = StepSecrets, grace, RuleGrace
	default:
		p.Step, p.Days, p.Rule = StepAnonymise, anonymise, RuleAnonymise
	}
	p.Due = r.Since.AddDate(0, 0, p.Days)
	if r.Postponed != nil && r.Postponed.Until.After(p.Due) {
		p.Due = r.Postponed.Until
	}
	p.At = NextPass(p.Due)
	return p
}

// plan returns the next step of every account, by the pass and the
// account.
func (s *Service) plan() ([]Planned, error) {
	grace, anonymise, err := s.deletionTerms()
	if err != nil {
		return nil, err
	}
	recs, err := s.lostRecords()
	if err != nil {
		return nil, err
	}
	out := make([]Planned, 0, len(recs))
	for k := range recs {
		r := recs[k]
		out = append(out, step(k, &r, grace, anonymise))
	}
	slices.SortFunc(out, func(a, b Planned) int {
		if c := a.At.Compare(b.At); c != 0 {
			return c
		}
		if c := strings.Compare(a.Account, b.Account); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

// dueSteps returns the steps a pass at now runs: none of an account that
// waits.
func dueSteps(all []Planned, now time.Time) []Planned {
	var out []Planned
	for _, p := range all {
		if !p.At.After(now) && !p.Waits {
			out = append(out, p)
		}
	}
	return out
}

func (s *Service) held() (*heldRecord, error) {
	raw, err := s.st.Get(store.BucketPlannedDeletion, keyHeld)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var h heldRecord
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("privacy: held deletion: %w", store.ErrCorrupted)
	}
	return &h, nil
}

func (s *Service) dropHeld() error {
	if err := s.st.Delete(store.BucketPlannedDeletion, keyHeld); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// Planned returns the steps of the next PlannedDays days, the steps
// already due, and a held pass with the steps of its list still due.
func (s *Service) Planned() (PlannedView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.Terms()
	if err != nil {
		return PlannedView{}, err
	}
	all, err := s.plan()
	if err != nil {
		return PlannedView{}, err
	}
	now := s.now()
	v := PlannedView{Items: []Planned{}, Next: NextPass(now), PostponeMax: t.PostponeMaxDays, MassGuard: t.MassGuard}
	until := now.AddDate(0, 0, PlannedDays)
	for _, p := range all {
		if !p.At.After(until) {
			v.Items = append(v.Items, p)
		}
	}
	h, err := s.held()
	if err != nil || h == nil {
		return v, err
	}
	held := &Held{Token: h.Token, At: h.At, Items: []Planned{}}
	for _, p := range dueSteps(all, now) {
		if slices.Contains(h.Keys, p.ID) {
			held.Items = append(held.Items, p)
		}
	}
	// A step postponed since the hold leaves the list: the confirmation
	// would not run it either.
	if held.Count = len(held.Items); held.Count > 0 {
		v.Held = held
	}
	return v, nil
}

// validReason reports whether a reason of a postponement is acceptable:
// some text, at most MaxReason characters, no control characters but
// line breaks.
func validReason(r string) bool {
	if strings.TrimSpace(r) == "" || len([]rune(r)) > MaxReason {
		return false
	}
	return !strings.ContainsFunc(r, func(c rune) bool { return unicode.IsControl(c) && c != '\n' && c != '\r' })
}

// Postpone puts off the next step of the account id by days (1 to
// privacy.postpone_max_days) from its term, or from now when the term
// passed; reason is required. It can be repeated.
func (s *Service) Postpone(id string, days int, reason, by string) (Planned, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, err := s.Terms()
	if err != nil {
		return Planned{}, err
	}
	if days < 1 || days > t.PostponeMaxDays {
		return Planned{}, fmt.Errorf("%w: days must be 1-%d", ErrInvalid, t.PostponeMaxDays)
	}
	if !validReason(reason) {
		return Planned{}, fmt.Errorf("%w: the reason is required, at most %d characters", ErrInvalid, MaxReason)
	}
	recs, err := s.lostRecords()
	if err != nil {
		return Planned{}, err
	}
	r, ok := recs[id]
	if !ok || strings.HasPrefix(id, "~") {
		return Planned{}, ErrNotFound
	}
	grace, anonymise, err := s.deletionTerms()
	if err != nil {
		return Planned{}, err
	}
	now := s.now()
	base := step(id, &r, grace, anonymise).Due
	if base.Before(now) {
		base = now
	}
	r.Postponed = &Postponement{Until: base.AddDate(0, 0, days), Reason: strings.TrimSpace(reason), By: by, At: now.UTC()}
	if err := s.putLost(id, &r); err != nil {
		return Planned{}, err
	}
	s.ev.Emit(events.Event{Event: events.DeletionPostponed, Level: events.LevelMedium,
		Data: map[string]any{"account": r.Account, "by": by, "until": r.Postponed.Until.UTC().Format(time.RFC3339)}})
	return step(id, &r, grace, anonymise), nil
}

// newToken returns a token that binds a confirmation to a held list.
func newToken() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("privacy: token: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Pass runs the steps that are due: once a day at PassHour, and when the
// daemon starts after a missed pass. A pass over privacy.mass_guard
// accounts runs nothing and waits for ConfirmHeld; deletion_held is sent
// once per list. The retention terms of the section run either way.
func (s *Service) Pass(ctx context.Context, exec Executor) (PassResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res PassResult
	t, err := s.Terms()
	if err != nil {
		return res, err
	}
	all, err := s.plan()
	if err != nil {
		return res, err
	}
	now := s.now()
	due := dueSteps(all, now)
	if len(due) > t.MassGuard {
		res.Held = len(due)
		if err := s.hold(due, now); err != nil {
			return res, err
		}
	} else {
		if err := s.dropHeld(); err != nil {
			return res, err
		}
		s.run(ctx, exec, due, &res)
	}
	if err := s.retention(now, &res); err != nil {
		return res, err
	}
	return res, nil
}

// hold records the list of a held pass; a list already held keeps its
// token and sends no second event.
func (s *Service) hold(due []Planned, now time.Time) error {
	keys := make([]string, 0, len(due))
	for _, p := range due {
		keys = append(keys, p.ID)
	}
	slices.Sort(keys)
	h, err := s.held()
	if err != nil {
		return err
	}
	if h != nil && slices.Equal(h.Keys, keys) {
		return nil
	}
	tok, err := newToken()
	if err != nil {
		return err
	}
	raw, err := json.Marshal(heldRecord{At: now.UTC(), Keys: keys, Token: tok})
	if err != nil {
		return err
	}
	if err := s.st.Put(store.BucketPlannedDeletion, keyHeld, raw); err != nil {
		return err
	}
	s.ev.Emit(events.Event{Event: events.DeletionHeld, Level: events.LevelHigh, Data: map[string]any{"count": len(keys)}})
	return nil
}

// ConfirmHeld runs the held pass whose token the administrator confirmed:
// exactly the accounts of its list that are still due. A list held anew
// since, or no list, is ErrHeldChanged. The caller runs Track first, so
// that an account with its access back is not due any more.
func (s *Service) ConfirmHeld(ctx context.Context, token string, exec Executor) (PassResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var res PassResult
	h, err := s.held()
	if err != nil {
		return res, err
	}
	if h == nil || subtle.ConstantTimeCompare([]byte(h.Token), []byte(token)) != 1 {
		return res, ErrHeldChanged
	}
	all, err := s.plan()
	if err != nil {
		return res, err
	}
	var due []Planned
	for _, p := range dueSteps(all, s.now()) {
		if slices.Contains(h.Keys, p.ID) {
			due = append(due, p)
		}
	}
	if err := s.dropHeld(); err != nil {
		return res, err
	}
	s.run(ctx, exec, due, &res)
	return res, nil
}

// run runs the steps and sends one event per kind and rule.
func (s *Service) run(ctx context.Context, exec Executor, due []Planned, res *PassResult) {
	anonymised := map[string]int{}
	for i := range due {
		p := &due[i]
		still, err := exec.LostAccess(ctx, *p)
		if err == nil && !still {
			res.Skipped++
			continue
		}
		switch {
		case err != nil:
		case p.Step == StepSecrets:
			err = s.runSecrets(ctx, exec, p)
			if err == nil {
				res.Secrets++
			}
		case p.Step == StepAnonymise:
			var done bool
			done, err = s.runAnonymise(ctx, exec, p)
			if done {
				res.Anonymised++
				anonymised[p.Rule]++
			} else if err == nil {
				res.Skipped++
			}
		}
		if err != nil {
			res.Skipped++
			s.log.Warn("planned deletion: step not run", "step", p.Step, "err", err)
		}
	}
	if res.Secrets > 0 {
		s.reportDeleted(DeletedSecrets, res.Secrets, RuleGrace)
	}
	for _, rule := range []string{RuleGrace, RuleAnonymise} {
		if n := anonymised[rule]; n > 0 {
			s.ev.Emit(events.Event{Event: events.DataAnonymised, Level: events.LevelMedium,
				Data: map[string]any{"kind": AnonymisedAccount, "count": n, "rule": rule}})
		}
	}
}

func (s *Service) runSecrets(ctx context.Context, exec Executor, p *Planned) error {
	if err := exec.DeleteSecrets(ctx, *p); err != nil {
		return err
	}
	recs, err := s.lostRecords()
	if err != nil {
		return err
	}
	if r, ok := recs[p.ID]; ok {
		r.Secrets, r.Postponed = false, nil
		if err := s.putLost(p.ID, &r); err != nil {
			return err
		}
	}
	s.logDeletion(p.ID, DeleteSecrets)
	return nil
}

// runAnonymise anonymises an account. While a request of the person
// waits for its answer, the step waits too: the answer needs the data.
func (s *Service) runAnonymise(ctx context.Context, exec Executor, p *Planned) (bool, error) {
	reqs, err := s.AccountRequests(p.ID)
	if err != nil {
		return false, err
	}
	for i := range reqs {
		if reqs[i].Closed == nil {
			return false, nil
		}
	}
	if err := exec.Anonymise(ctx, *p); err != nil {
		return false, err
	}
	if err := s.forget(p.ID, reqs); err != nil {
		return false, err
	}
	s.logDeletion(p.ID, DeleteAnonymise)
	return true, nil
}

// forget deletes the records of the section that identify the person:
// the acknowledgements of the notice, the copies of data and the count
// of the deletion. The closed requests and the log are kept for their
// own term (RuleRetention).
func (s *Service) forget(key string, reqs []Request) error {
	if err := s.st.Delete(store.BucketNoticeAcks, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	for i := range reqs {
		if reqs[i].Copy == CopyReady {
			if err := s.dropCopy(&reqs[i], CopyExpired); err != nil {
				return err
			}
		}
	}
	if err := s.st.Delete(store.BucketPlannedDeletion, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return nil
}

// logDeletion writes the entry of a step to the log of actions with
// personal data; the service is its author.
func (s *Service) logDeletion(key, what string) {
	if s.plog == nil {
		return
	}
	if err := s.plog.Record(key, LogEntry{Action: ActDelete, What: []string{what}, Purpose: PurposeRecords}); err != nil {
		s.plog.Missed(1)
		s.log.Warn("log of actions with personal data: entry not written", "action", ActDelete, "err", err)
	}
}

func (s *Service) reportDeleted(kind string, n int, rule string) {
	s.ev.Emit(DeletedEvent(kind, n, rule))
}

// DeletedEvent is data_deleted for n records of kind deleted by a rule.
func DeletedEvent(kind string, n int, rule string) events.Event {
	return events.Event{Event: events.DataDeleted, Level: events.LevelMedium,
		Data: map[string]any{"kind": kind, "count": n, "rule": rule}}
}

// ReportDeleted sends data_deleted for records deleted outside the
// section by a rule: the history of the own directory, groups, NT
// hashes. Nothing is sent for none.
func (s *Service) ReportDeleted(kind string, n int, rule string) {
	if n > 0 {
		s.reportDeleted(kind, n, rule)
	}
}

// PruneLog deletes the entries of the log of actions with personal data
// kept past the end of their year plus 12 months: a task of the pass of
// deletion, and all of it that runs where the section does not work.
func (s *Service) PruneLog(now time.Time) (int, error) {
	if s.plog == nil {
		return 0, nil
	}
	n, err := s.plog.Prune(RetentionCut(now))
	if err != nil {
		return 0, err
	}
	s.ReportDeleted(DeletedLog, n, RuleRetention)
	return n, nil
}

// retention deletes the entries of the log and the closed requests kept
// past the end of their year plus 12 months, and the records of breaches
// closed longer than privacy.breach_log_days ago.
func (s *Service) retention(now time.Time, res *PassResult) error {
	cut := RetentionCut(now)
	var err error
	if res.Log, err = s.PruneLog(now); err != nil {
		return err
	}
	reqs, err := s.requests()
	if err != nil {
		return err
	}
	n := 0
	for i := range reqs {
		r := &reqs[i]
		if r.Closed == nil || !r.Closed.Before(cut) {
			continue
		}
		if err := s.st.Delete(store.BucketDataCopies, r.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := s.st.Delete(store.BucketDataRequests, r.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		n++
	}
	res.Requests = n
	s.ReportDeleted(DeletedRequests, n, RuleRetention)
	t, err := s.Terms()
	if err != nil {
		return err
	}
	if res.Breaches, err = s.pruneBreaches(now, t.BreachLogDays); err != nil {
		return err
	}
	s.ReportDeleted(DeletedBreaches, res.Breaches, RuleBreachLog)
	return nil
}

// NotifyPlanned sends deletion_planned about 24 hours before a pass that
// has steps to run, once per pass. It is called every hour.
func (s *Service) NotifyPlanned() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	next := NextPass(now)
	if next.Sub(now) > 24*time.Hour {
		return nil
	}
	last, err := s.timeOf(keyNotified)
	if err != nil {
		return err
	}
	if last.Equal(next) {
		return nil
	}
	all, err := s.plan()
	if err != nil {
		return err
	}
	n := len(dueSteps(all, next))
	if n == 0 {
		return nil
	}
	if err := s.putTime(keyNotified, next); err != nil {
		return err
	}
	s.ev.Emit(events.Event{Event: events.DeletionPlanned, Level: events.LevelMedium,
		Data: map[string]any{"count": n, "at": next.UTC().Format(time.RFC3339)}})
	return nil
}
