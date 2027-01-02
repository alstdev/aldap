package privacy

// This file: the copy of data of a person (SPEC §27.3). It is formed only
// for a request, kept sealed in the store, downloaded once by the person
// (or by an administrator for a written request) and deleted after the
// download or the term.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

// States of the copy of a request for a copy.
const (
	// CopyReady: the copy is kept and can be downloaded.
	CopyReady = "ready"
	// CopyDownloaded: the person downloaded the copy; it is deleted.
	CopyDownloaded = "downloaded"
	// CopyExpired: the copy was not downloaded in time; it is deleted.
	CopyExpired = "expired"
)

// Rules and kinds of data_deleted for the copies.
const (
	DeletedCopy     = "copy"
	RuleDownloaded  = "downloaded"
	RuleCopyExpired = "copy_available_days"
)

// Access states of the copy.
const (
	AccessActive   = "active"
	AccessDisabled = "disabled"
	AccessExpired  = "expired"
	AccessLocked   = "locked"
	// AccessMarked: the record is marked for deletion and kept until the
	// term for a mistake ends.
	AccessMarked = "marked"
	AccessNone   = "none"
)

// ErrNoCopy reports that the request has no copy to download: none was
// formed, it was downloaded or expired, or the caller may not download it.
var ErrNoCopy = errors.New("privacy: no copy of data to download")

// CopyData is what the copy holds besides what the section keeps itself
// (the requests, the acknowledgements and the notice). The caller reads it
// from the own directory or the copies of the directory and the vault.
type CopyData struct {
	// Name is the display name of the person; Org the name of the
	// organization.
	Name string
	Org  string
	// Fields are the values of the record in the order to show.
	Fields []CopyField
	// Access is one of the Access* states.
	Access string
	// Blocks are the blocks of the account with their reason.
	Blocks []CopyBlock
	// HeldSince is when the account began to wait for a decision about its
	// name, nil when it does not; LinkOnly tells that its password and 2FA
	// are set up with a link alone (SPEC §50.3).
	HeldSince *time.Time
	LinkOnly  bool
	// Inactivity is the lock for inactivity of the account and of its
	// access to applications (SPEC §34.5): set or coming, with the date.
	Inactivity []CopyInactive
	// LastAction is the last action with the account, nil when none is
	// noted; AppUses are the last sign-ins to applications (SPEC §32.3,
	// §34.2).
	LastAction *time.Time
	AppUses    []CopyAppUse
	// Role is the role in the administrator console, "" for none;
	// ConsolePasswordSet is when the password of the console was set.
	Role               string
	ConsolePasswordSet *time.Time
	// PasswordSet is when the own password was set; nil without one.
	PasswordSet *time.Time
	// TOTP tells that an authenticator app is connected.
	TOTP bool
	// AppPasswords are the passwords of applications of the account
	// (SPEC §31.7): which application, when set, when last used.
	AppPasswords []CopyAppPassword
	// SSH tells that the record keeps SSH keys; Keys lists them.
	SSH  bool
	Keys []CopyKey
	// SigninDays is how many days the sign-in history is kept (SPEC
	// §38.5), 0 when it is not; SignIns are the records of the person
	// within them. SigninsCut tells that older ones did not fit.
	SigninDays int
	SignIns    []CopySignin
	SigninsCut bool
	// Events are the other records about the person within the same term
	// (SPEC §47.6).
	Events []CopyEvent
	// Logins are the names the person signs in with and signed in with
	// before, by which the history finds the entries of the person.
	Logins []string
	// Browsers are the trusted browsers of the person (SPEC §39.10);
	// BrowserDays is how long one without sign-ins is kept.
	Browsers    []CopyBrowser
	BrowserDays int
	// Systems show the person the requests to confirm a sign-in (SPEC
	// §36.7).
	Systems []CopySystem
	// ValueDays is how many days the data before and after a change is
	// kept (SPEC §42.3), 0 when it is not; Values are the changes, the
	// oldest first. ValuesCut tells that older ones did not fit.
	ValueDays int
	Values    []CopyValue
	ValuesCut bool
	// Entries are the entries of the log of the person, the history of
	// the own directory included, with the requests they answer.
	Entries []LogEntry
}

// CopyField is a field of the record with its values.
type CopyField struct {
	Attr string
	// Labels names a custom field.
	Labels Lang
	Values []string
}

// CopyEvent is an event about the person: never which administrator did it,
// nor from where.
type CopyEvent struct {
	// First and Last are the times of the equal records of a day the entry
	// joins, Count their number.
	First, Last time.Time
	Count       int
	// Kind is the type of the event, App the application it is about.
	Kind, App string
}

// CopyValue is a change of the data of the person: never who made it.
type CopyValue struct {
	At time.Time
	// Attr is a field of the record or one of the Value* codes; Labels
	// names a custom field.
	Attr   string
	Labels Lang
	// From and To are the values before and after; empty: none.
	From, To []string
	// Secret: a password or a 2FA secret changed; it has no values.
	Secret bool
}

// The codes of CopyValue.Attr that are no field of the record.
const (
	ValueDisabled        = "disabled"
	ValueExpires         = "expires"
	ValueGroups          = "groups"
	ValueMarked          = "marked_for_deletion"
	ValuePassword        = "password"
	ValueTOTP            = "totp"
	ValueAppPassword     = "app_password"
	ValueConsolePassword = "console_password"
)

// CopyAppPassword is a password of an application: never the password or
// its hash.
type CopyAppPassword struct {
	// App is the name of the application for people.
	App string
	Set time.Time
	// Last is the last sign-in with it; nil before the first.
	Last *time.Time
}

// CopyAppUse is the last sign-in to an application.
type CopyAppUse struct {
	// App is the name of the application for people.
	App  string
	Last time.Time
}

// CopyBlock is a block of the account.
type CopyBlock struct {
	Reason string
	From   time.Time
	Until  *time.Time
}

// CopyInactive is a lock for inactivity: App names the application for
// people, empty for the whole account; Locked tells a lock set at Date,
// else the lock comes at Date.
type CopyInactive struct {
	App    string
	Locked bool
	Date   time.Time
}

// CopyBrowser is a trusted browser of the person, without its key.
type CopyBrowser struct {
	// Page is SigninPagePortal or SigninPageConsole.
	Page string
	// Kind and System are the codes of the browser and of its operating
	// system (internal/browsers).
	Kind, System string
	Added, Used  time.Time
	// Days are the days of its sign-ins, ascending.
	Days []time.Time
}

// CopySystem is a system that shows the person the sign-in requests.
type CopySystem struct {
	Name string
	// Fields are what it is told about the person (SystemID and the
	// others).
	Fields []string
	// Since is when the person connected it; nil for one the
	// administrator set up.
	Since *time.Time
}

// CopySignin is an entry of the sign-in history of the person: the
// records of one day that differ in the time only. It never names who set
// or removed a lock.
type CopySignin struct {
	// First and Last are the times of the first and the last of Count.
	First, Last time.Time
	Count       int
	// App is the name of the application for people; empty for a sign-in
	// to a page, which Page names.
	App string
	// Page is SigninPagePortal or SigninPageConsole.
	Page    string
	Address string
	// Result is ok, fail, blocked, lock or unlock (signin.Results).
	Result string
	// Reason is why the sign-in was refused, a code of the events.
	Reason string
	// Until is the end of a lock.
	Until *time.Time
	// Scope is where a lock acts: SigninScopeAll, SigninScopeDirectory,
	// SigninScopeApp (App names it), or empty.
	Scope string
}

// Pages a person signs in to and the scopes of a lock.
const (
	SigninPagePortal     = "portal"
	SigninPageConsole    = "admin"
	SigninScopeAll       = "all"
	SigninScopeDirectory = "directory"
	SigninScopeApp       = "app"
)

// CopyKey is an SSH key: the type, the comment and when it was added.
type CopyKey struct {
	Type    string
	Comment string
	Added   *time.Time
}

// copyRecord is a kept copy, keyed by the request id.
type copyRecord struct {
	Key     string    `json:"key"`
	Account string    `json:"account"`
	Until   time.Time `json:"until"`
	HTML    []byte    `json:"html"`
}

// FormCopy forms the copy of data of an open request for a copy in lang,
// closes the request as done and keeps the copy for
// privacy.copy_available_days. by is the administrator or the token; the
// entry of the log names the actor of ctx. Without the entry of the log
// nothing is formed.
func (s *Service) FormCopy(ctx context.Context, id, lang, by string, d CopyData) (Request, error) {
	if !slices.Contains(Langs, lang) {
		return Request{}, fmt.Errorf("%w: language %q", ErrInvalid, lang)
	}
	terms, err := s.Terms()
	if err != nil {
		return Request{}, err
	}
	doc, err := s.factsDoc(ctx, lang)
	if err != nil {
		return Request{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.request(id)
	if err != nil {
		return Request{}, err
	}
	switch {
	case !r.Open():
		return Request{}, ErrRequestClosed
	case r.Type != ReqCopy:
		return Request{}, fmt.Errorf("%w: the request is not for a copy", ErrInvalid)
	}
	now := s.now().UTC().Truncate(time.Second)
	until := now.Add(time.Duration(terms.CopyAvailableDays) * 24 * time.Hour)
	actor := ActorOf(ctx)
	entry := LogEntry{Time: now, Action: ActExport, What: []string{ExportCopy}, By: actor.By, Role: actor.Role, Purpose: PurposeRequest, Request: r.Ref()}
	r.Closed, r.Outcome, r.Answer, r.ClosedBy = &now, OutcomeDone, "", by
	r.Copy, r.CopyUntil, r.CopyLang = CopyReady, &until, lang
	reqs, err := s.AccountRequests(r.Key)
	if err != nil {
		return Request{}, err
	}
	for i := range reqs {
		if reqs[i].ID == r.ID {
			reqs[i] = r
		}
	}
	acks, err := s.ackRecord(r.Key)
	if err != nil {
		return Request{}, err
	}
	d.Entries = append(slices.Clone(d.Entries), entry)
	html, err := renderCopy(lang, &d, &r, reqs, acks.Acks, doc, now)
	if err != nil {
		return Request{}, err
	}
	if s.plog != nil {
		if err := s.plog.Record(r.Key, entry); err != nil {
			return Request{}, fmt.Errorf("privacy: the log of the copy: %w", err)
		}
	}
	raw, err := json.Marshal(copyRecord{Key: r.Key, Account: r.Account, Until: until, HTML: html})
	if err != nil {
		return Request{}, err
	}
	if err := s.st.Put(store.BucketDataCopies, r.ID, raw); err != nil {
		return Request{}, err
	}
	if err := s.putRequest(&r); err != nil {
		return Request{}, err
	}
	s.ev.Emit(events.Event{Event: events.DataCopyPrepared, Level: events.LevelMedium, Data: map[string]any{"account": r.Account, "by": by}})
	s.ev.Emit(events.Event{Event: events.DataRequestClosed, Level: events.LevelMedium,
		Data: map[string]any{"type": r.Type, "outcome": r.Outcome, "by": by}})
	return r, nil
}

// factsDoc is the section «Facts of the processing»: the notice in force,
// or the notice the settings make while none is published.
func (s *Service) factsDoc(ctx context.Context, lang string) (Doc, error) {
	cur, err := s.current()
	if err != nil {
		return Doc{}, err
	}
	if cur != nil {
		return cur.Doc(lang), nil
	}
	in, _, err := s.inputs(ctx)
	if err != nil {
		return Doc{}, err
	}
	draft, err := s.draft(nil)
	if err != nil {
		return Doc{}, err
	}
	return render(lang, in, draft)
}

// keptCopy reads the kept copy of a request; an expired one is deleted
// and reported as ErrNoCopy. The caller holds s.mu.
func (s *Service) keptCopy(r *Request) (copyRecord, error) {
	if r.Copy != CopyReady {
		return copyRecord{}, ErrNoCopy
	}
	raw, err := s.st.Get(store.BucketDataCopies, r.ID)
	if errors.Is(err, store.ErrNotFound) {
		return copyRecord{}, ErrNoCopy
	}
	if err != nil {
		return copyRecord{}, err
	}
	var c copyRecord
	if err := json.Unmarshal(raw, &c); err != nil {
		return copyRecord{}, fmt.Errorf("privacy: copy: %w", store.ErrCorrupted)
	}
	if !s.now().Before(c.Until) {
		if err := s.dropCopy(r, CopyExpired); err != nil {
			return copyRecord{}, err
		}
		s.deleted(1, RuleCopyExpired)
		return copyRecord{}, ErrNoCopy
	}
	return c, nil
}

// dropCopy deletes the kept copy of a request and records why. The caller
// holds s.mu.
func (s *Service) dropCopy(r *Request, state string) error {
	if err := s.st.Delete(store.BucketDataCopies, r.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	r.Copy, r.CopyUntil = state, nil
	return s.putRequest(r)
}

func (s *Service) deleted(n int, rule string) {
	s.ev.Emit(events.Event{Event: events.DataDeleted, Level: events.LevelMedium,
		Data: map[string]any{"kind": DeletedCopy, "count": n, "rule": rule}})
}

// TakeCopy hands the person the copy of a request sent on the user page
// and deletes it: the copy is downloaded once, and a download cut short
// counts as done. It is the own action of the person: the log keeps no
// entry. A request of another account, a written request or a request
// without a kept copy is ErrNoCopy.
func (s *Service) TakeCopy(key, id string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.request(id)
	if errors.Is(err, ErrNotFound) || (err == nil && (key == "" || r.Key != key || r.Source != SourcePage)) {
		return nil, ErrNoCopy
	}
	if err != nil {
		return nil, err
	}
	c, err := s.keptCopy(&r)
	if err != nil {
		return nil, err
	}
	if err := s.dropCopy(&r, CopyDownloaded); err != nil {
		return nil, err
	}
	s.ev.Emit(events.Event{Event: events.DataCopyDownloaded, Level: events.LevelMedium, Data: map[string]any{"account": r.Account, "by": r.Account}})
	s.deleted(1, RuleDownloaded)
	return c.HTML, nil
}

// ReadCopy hands an administrator the copy of a written request; the copy
// stays until its term, and every download is an entry of the log. The
// copy of a request sent on the user page is for the person only:
// ErrNoCopy.
func (s *Service) ReadCopy(ctx context.Context, id, by string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.request(id)
	if errors.Is(err, ErrNotFound) || (err == nil && r.Source != SourceLetter) {
		return nil, ErrNoCopy
	}
	if err != nil {
		return nil, err
	}
	c, err := s.keptCopy(&r)
	if err != nil {
		return nil, err
	}
	if s.plog != nil {
		actor := ActorOf(ctx)
		e := LogEntry{Time: s.now().UTC().Truncate(time.Second), Action: ActExport, What: []string{ExportCopyDownload},
			By: actor.By, Role: actor.Role, Purpose: PurposeRequest, Request: r.Ref()}
		if err := s.plog.Record(r.Key, e); err != nil {
			return nil, fmt.Errorf("privacy: the log of the copy: %w", err)
		}
	}
	s.ev.Emit(events.Event{Event: events.DataCopyDownloaded, Level: events.LevelMedium, Data: map[string]any{"account": r.Account, "by": by}})
	return c.HTML, nil
}

// PruneCopies deletes the copies whose term passed and returns how many.
func (s *Service) PruneCopies() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var due []string
	err := s.st.ForEach(store.BucketDataCopies, func(id string, raw []byte) error {
		var c copyRecord
		if err := json.Unmarshal(raw, &c); err != nil || !now.Before(c.Until) {
			due = append(due, id)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range due {
		r, err := s.request(id)
		switch {
		case errors.Is(err, ErrNotFound):
			if err := s.st.Delete(store.BucketDataCopies, id); err != nil && !errors.Is(err, store.ErrNotFound) {
				return n, err
			}
		case err != nil:
			return n, err
		default:
			if err := s.dropCopy(&r, CopyExpired); err != nil {
				return n, err
			}
		}
		n++
	}
	if n > 0 {
		s.deleted(n, RuleCopyExpired)
	}
	return n, nil
}
