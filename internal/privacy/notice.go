package privacy

// This file: the data processing notice (SPEC §27.2): the draft of the
// texts the administrator writes, the published versions and the records
// of acknowledgement.

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/events"
	"aldap/internal/store"
)

// MaxText bounds one text of the administrator in characters.
const MaxText = 4000

// Lang holds a text in both languages.
type Lang struct {
	EN string `json:"en"`
	UK string `json:"uk"`
}

// In returns the text of a language.
func (l Lang) In(lang string) string {
	if lang == LangUK {
		return l.UK
	}
	return l.EN
}

// Texts are the parts of the notice the administrator writes: the
// introduction, «Where the data is kept» and «Transfer abroad». An empty
// text leaves its part out; an empty «Transfer abroad» reads «Not
// transferred».
type Texts struct {
	Intro  Lang `json:"intro"`
	Where  Lang `json:"where"`
	Abroad Lang `json:"abroad"`
}

// Validate checks the length and the characters of every text.
func (t Texts) Validate() error {
	for _, x := range []struct {
		key string
		v   Lang
	}{{"intro", t.Intro}, {"where", t.Where}, {"abroad", t.Abroad}} {
		for _, l := range []struct{ lang, v string }{{LangEN, x.v.EN}, {LangUK, x.v.UK}} {
			if err := checkText(l.v); err != nil {
				return fmt.Errorf("%w: %s.%s %w", ErrInvalid, x.key, l.lang, err)
			}
		}
	}
	return nil
}

func checkText(v string) error {
	if !utf8.ValidString(v) {
		return errors.New("must be valid UTF-8")
	}
	if utf8.RuneCountInString(v) > MaxText {
		return fmt.Errorf("must be at most %d characters", MaxText)
	}
	for _, r := range v {
		if unicode.IsControl(r) && r != '\n' {
			return errors.New("must not contain control characters")
		}
	}
	return nil
}

// normalized returns the texts with line breaks as \n and without
// surrounding spaces, so that a saved draft equals what it shows.
func (t Texts) normalized() Texts {
	n := func(s string) string {
		return strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"))
	}
	for _, l := range []*Lang{&t.Intro, &t.Where, &t.Abroad} {
		l.EN, l.UK = n(l.EN), n(l.UK)
	}
	return t
}

// Field is a field of people the notice names.
type Field struct {
	// Attr is the attribute: a built-in one has its name in the texts.
	Attr string `json:"attr"`
	// Labels name a custom field (SPEC §25.5); empty for a built-in one.
	Labels Lang `json:"labels,omitzero"`
}

// Recipient is an application and the fields it receives.
type Recipient struct {
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
	// Disabled: the application also gets the accounts that are disabled
	// in the directory (profile include_disabled, SPEC §32.3).
	Disabled bool `json:"disabled,omitempty"`
}

// Kinds of a Receiver.
const (
	ReceiverStdout  = "stdout"
	ReceiverSyslog  = "syslog"
	ReceiverWebhook = "webhook"
	ReceiverToken   = "token"
)

// Receiver is a system outside, not an application, that gets events about
// people or, with a token of the API, reads their data (SPEC §47.5).
type Receiver struct {
	Kind string `json:"kind"`
	// Name is what the administrator calls it; "" for the output of the
	// server and the log server.
	Name string `json:"name,omitempty"`
}

// Kinds of a Place besides those of a Receiver.
const (
	PlaceApp     = "app"
	PlaceHosting = "hosting"
)

// Place is a recipient that keeps data of people outside the servers of the
// organization (SPEC §47.5), in the country of the law or abroad.
type Place struct {
	Kind    string `json:"kind"`
	Name    string `json:"name,omitempty"`
	Country string `json:"country"`
	// Ground: the country needs a ground of the transfer. Its text is in
	// the register only: it may name a contract.
	Ground bool   `json:"ground,omitempty"`
	Basis  string `json:"-"`
}

// What a System is told about a person.
const (
	SystemID    = "id"
	SystemLogin = "login"
	SystemName  = "name"
	SystemMail  = "mail"
)

// System is a system outside that shows people the requests to confirm
// their sign-ins (SPEC §36.7).
type System struct {
	Name string `json:"name"`
	// Fields are what it is told about the person besides the requests:
	// SystemID and the others, in this order.
	Fields []string `json:"fields"`
	// Paired: only for the people who connected it on the user page.
	Paired bool `json:"paired,omitempty"`
}

// Inputs are what the automatic sections of a version were built from.
// Comparing them with the current ones tells why a notice is out of date.
type Inputs struct {
	Mode       string `json:"mode"`
	Controller string `json:"controller"`
	// Address is the legal address of the controller; "" in a version from
	// before the notice named it (SPEC §47.4).
	Address      string      `json:"controller_address,omitempty"`
	Contact      string      `json:"contact"`
	Fields       []Field     `json:"fields"`
	Recipients   []Recipient `json:"recipients"`
	Linux        bool        `json:"linux,omitempty"`
	AppPasswords bool        `json:"app_passwords,omitempty"`
	Notifiers    []string    `json:"notifiers,omitempty"`
	// InactivityNotifiers receive when access ends for inactivity.
	InactivityNotifiers []string `json:"inactivity_notifiers,omitempty"`
	GraceDays           int      `json:"grace_days"`
	AnonymiseAfterDays  int      `json:"anonymise_after_days"`
	ChangeNoticeDays    int      `json:"change_notice_days"`
	BackupDays          int      `json:"backup_days,omitempty"`
	// BrowserDays is how long a browser without sign-ins is kept; 0 in
	// a version from before the notice named the browsers. The modes of
	// [trusted_browsers] are not among the inputs: the line about the
	// browsers is the same in every mode (SPEC §39.10).
	BrowserDays int `json:"browser_days,omitempty"`
	// ValueDays is how long the log of values keeps the data of people
	// before and after a change (SPEC §42.3); 0 where no such log is kept
	// and in a version from before the notice named it.
	ValueDays int `json:"change_values_days,omitempty"`
	// EventDays is how long the store keeps the sign-in history and the
	// other events (SPEC §47.6); 0 where none are kept and in a version from
	// before the notice named them.
	EventDays int `json:"signin_history_days,omitempty"`
	// Failures and Inactivity are the locks the notice explains as automated
	// decisions (SPEC §47.3).
	Failures   bool `json:"failure_locks,omitempty"`
	Inactivity bool `json:"inactivity_locks,omitempty"`
	// Lockdown: an attack closes the sign-in to the applications by itself
	// (SPEC §9), which the notice explains too.
	Lockdown bool `json:"lockdown,omitempty"`
	// Approvals: an application asks people to confirm their sign-ins
	// (SPEC §36.4).
	Approvals bool `json:"approvals,omitempty"`
	// Pause: the notice explains the pause of the approvals (SPEC §36.2) as
	// an automated decision; false in a version with Approvals from before
	// that.
	Pause bool `json:"approval_pause,omitempty"`
	// Names: an account with a name that belonged to another entry of the
	// directory waits for a decision (SPEC §50.3); false in the own directory
	// and in a version from before that.
	Names bool `json:"name_holds,omitempty"`
	// Systems get the requests to confirm a sign-in (SPEC §36.7).
	Systems []System `json:"systems,omitempty"`
	// Receivers are the other systems that get data; Places are the
	// recipients outside the servers of the organization (SPEC §47.5).
	Receivers []Receiver `json:"receivers,omitempty"`
	Places    []Place    `json:"places,omitempty"`
	// Law is the country whose law the notice follows (LawCountry): a
	// recipient there is no transfer abroad. "" in a version from before
	// the notice told them apart.
	Law string `json:"law,omitempty"`
}

// LawCountry is the country of the law the notice, the register and the
// list of country.Adequate follow: every one of their texts names the Law
// of Ukraine «On Personal Data Protection», and no setting changes it.
const LawCountry = "UA"

// abroad are the places outside the country of the law.
func (in *Inputs) abroad() []Place {
	return slices.DeleteFunc(slices.Clone(in.Places), func(p Place) bool { return p.Country == LawCountry })
}

// hosted reports whether a company hosts the servers or the backup copies.
func (in *Inputs) hosted() bool {
	return slices.ContainsFunc(in.Places, func(p Place) bool { return p.Kind == PlaceHosting })
}

// Reasons a notice is out of date (NoticeState.Reasons), in this order.
const (
	ReasonController = "controller"
	ReasonAddress    = "controller_address"
	ReasonContact    = "contact"
	ReasonFields     = "fields"
	ReasonSource     = "source"
	ReasonRecipients = "recipients"
	ReasonGrace      = "grace_days"
	ReasonAnonymise  = "anonymise_after_days"
	ReasonChanges    = "change_notice_days"
	ReasonBackups    = "backup_days"
	ReasonBrowsers   = "browser_days"
	ReasonValues     = "change_values_days"
	ReasonEvents     = "signin_history_days"
	ReasonLocks      = "locks"
	ReasonApprovals  = "approvals"
	ReasonText       = "text"
)

// Values a notice is not published without (SPEC §47.4).
const (
	MissingController = "controller_name"
	MissingAddress    = "controller_address"
	MissingContact    = "contact"
)

// missing names the values that say who processes the data and are not set.
func (in *Inputs) missing() []string {
	var out []string
	for _, v := range []struct{ value, key string }{
		{in.Controller, MissingController}, {in.Address, MissingAddress}, {in.Contact, MissingContact},
	} {
		if strings.TrimSpace(v.value) == "" {
			out = append(out, v.key)
		}
	}
	return out
}

// IncompleteError refuses a version that would not say who processes the
// data; it matches ErrIncomplete.
type IncompleteError struct {
	// Missing are the keys of [privacy] that are not set; the name of the
	// organization on the user page stands in for controller_name.
	Missing []string
}

// Error names the keys to set.
func (e *IncompleteError) Error() string {
	return "privacy: set " + strings.Join(e.Keys(), ", ") + " first: a notice says who processes the data"
}

// Is matches ErrIncomplete.
func (e *IncompleteError) Is(target error) bool { return target == ErrIncomplete }

// Keys are the names of the missing values as the configuration has them.
func (e *IncompleteError) Keys() []string {
	out := make([]string, 0, len(e.Missing))
	for _, m := range e.Missing {
		out = append(out, "privacy."+m)
	}
	return out
}

// changed lists why b differs from a.
func changed(a, b Inputs) []string {
	var out []string
	add := func(diff bool, reason string) {
		if diff {
			out = append(out, reason)
		}
	}
	add(a.Controller != b.Controller, ReasonController)
	add(a.Address != b.Address, ReasonAddress)
	add(a.Contact != b.Contact, ReasonContact)
	add(!slices.Equal(a.Fields, b.Fields) || a.Linux != b.Linux || a.AppPasswords != b.AppPasswords, ReasonFields)
	add(a.Mode != b.Mode, ReasonSource)
	add(recipientsChanged(a, b), ReasonRecipients)
	add(a.GraceDays != b.GraceDays, ReasonGrace)
	add(a.AnonymiseAfterDays != b.AnonymiseAfterDays, ReasonAnonymise)
	add(a.ChangeNoticeDays != b.ChangeNoticeDays, ReasonChanges)
	add(a.BackupDays != b.BackupDays, ReasonBackups)
	add(a.BrowserDays != b.BrowserDays, ReasonBrowsers)
	add(a.ValueDays != b.ValueDays, ReasonValues)
	add(a.EventDays != b.EventDays, ReasonEvents)
	add(a.Failures != b.Failures || a.Inactivity != b.Inactivity || a.Lockdown != b.Lockdown || a.Names != b.Names ||
		a.Approvals == b.Approvals && a.Pause != b.Pause, ReasonLocks)
	add(a.Approvals != b.Approvals, ReasonApprovals)
	return out
}

// recipientsChanged reports whether b names other recipients of data than a,
// or puts one of them in another section.
func recipientsChanged(a, b Inputs) bool {
	if a.Law != b.Law && (a.hosted() || len(a.abroad()) != len(a.Places)) {
		return true
	}
	return !slices.EqualFunc(a.Recipients, b.Recipients, func(x, y Recipient) bool {
		return x.Name == y.Name && slices.Equal(x.Fields, y.Fields)
	}) || !slices.Equal(a.Notifiers, b.Notifiers) || !slices.Equal(a.InactivityNotifiers, b.InactivityNotifiers) ||
		!slices.EqualFunc(a.Systems, b.Systems, func(x, y System) bool {
			return x.Name == y.Name && x.Paired == y.Paired && slices.Equal(x.Fields, y.Fields)
		}) || !slices.Equal(a.Receivers, b.Receivers) || !slices.EqualFunc(a.Places, b.Places, func(x, y Place) bool {
		return x.Kind == y.Kind && x.Name == y.Name && x.Country == y.Country && x.Ground == y.Ground
	})
}

// Version is a published version of the notice. It does not change: the
// documents are kept as they were shown.
type Version struct {
	N         int       `json:"n"`
	Published time.Time `json:"published"`
	By        string    `json:"by"`
	Inputs    Inputs    `json:"inputs"`
	Texts     Texts     `json:"texts"`
	// Docs holds the document in every language, keyed by language.
	Docs map[string]Doc `json:"docs"`
}

// VersionInfo describes a version without its documents.
type VersionInfo struct {
	N         int       `json:"n"`
	Published time.Time `json:"published"`
	By        string    `json:"by"`
}

// Info returns the description of the version.
func (v *Version) Info() VersionInfo { return VersionInfo{N: v.N, Published: v.Published, By: v.By} }

// Doc returns the document of a language.
func (v *Version) Doc(lang string) Doc {
	if d, ok := v.Docs[lang]; ok {
		return d
	}
	return v.Docs[LangEN]
}

// NoticeState is what the console shows of the notice.
type NoticeState struct {
	// Draft holds the texts of the administrator being edited.
	Draft Texts `json:"draft"`
	// Current is the version in force; nil before the first one.
	Current *VersionInfo `json:"current,omitempty"`
	// Next is the number the next version gets.
	Next int `json:"next"`
	// Stale tells that the current version no longer matches the
	// settings or the draft; Reasons say why.
	Stale   bool     `json:"stale"`
	Reasons []string `json:"reasons,omitempty"`
	// Missing names what is not set of who processes the data
	// (MissingController, MissingAddress, MissingContact): no version is
	// published until all three are; the one in force stays (SPEC §47.4).
	Missing []string `json:"missing,omitempty"`
	// Read counts the people who acknowledged the current version.
	Read int `json:"read"`
	// People counts the people who can read it; -1 = unknown.
	People int `json:"people"`
	// Preview is the next version in every language, keyed by language.
	Preview map[string]Doc `json:"preview"`
	// Fixed tells that the console changes nothing (SPEC §32.11,
	// console_read_only): Draft is empty, the next version
	// has the default texts, and Saved holds the texts kept in the store
	// that do not apply.
	Fixed bool   `json:"fixed,omitempty"`
	Saved *Texts `json:"saved,omitempty"`
}

func versionKey(n int) string { return fmt.Sprintf("%s%08d", keyVersionPrefix, n) }

// draft returns the texts the next version gets: the texts being edited
// (none yet = the texts of the current version, or no texts at all), or
// none while the texts of the administrator do not apply (SPEC §32.11).
func (s *Service) draft(cur *Version) (Texts, error) {
	if s.config().Fixed {
		return Texts{}, nil
	}
	return s.savedDraft(cur)
}

// savedDraft returns the texts being edited as the store keeps them.
func (s *Service) savedDraft(cur *Version) (Texts, error) {
	raw, err := s.st.Get(store.BucketPrivacy, keyDraft)
	switch {
	case errors.Is(err, store.ErrNotFound):
		if cur != nil {
			return cur.Texts, nil
		}
		return Texts{}, nil
	case err != nil:
		return Texts{}, err
	}
	var t Texts
	if err := json.Unmarshal(raw, &t); err != nil {
		return Texts{}, fmt.Errorf("privacy: draft: %w", store.ErrCorrupted)
	}
	return t, nil
}

// DraftSaved reports texts of the administrator kept in the store.
func (s *Service) DraftSaved() (bool, error) {
	raw, err := s.st.Get(store.BucketPrivacy, keyDraft)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, nil
	case err != nil:
		return false, err
	}
	var t Texts
	if err := json.Unmarshal(raw, &t); err != nil {
		return false, fmt.Errorf("privacy: draft: %w", store.ErrCorrupted)
	}
	return t != (Texts{}), nil
}

// SetDraft keeps the texts of the administrator; nothing changes for
// people until a version is published.
func (s *Service) SetDraft(t Texts) (Texts, error) {
	t = t.normalized()
	if err := t.Validate(); err != nil {
		return Texts{}, err
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return Texts{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return t, s.st.Put(store.BucketPrivacy, keyDraft, raw)
}

// versions returns the numbers of the published versions, ascending.
func (s *Service) versions() ([]int, error) {
	var out []int
	err := s.st.ForEach(store.BucketPrivacy, func(k string, _ []byte) error {
		if n, ok := strings.CutPrefix(k, keyVersionPrefix); ok {
			v, err := strconv.Atoi(n)
			if err != nil {
				return fmt.Errorf("privacy: version key %q: %w", k, store.ErrCorrupted)
			}
			out = append(out, v)
		}
		return nil
	})
	sort.Ints(out)
	return out, err
}

// Version returns a published version.
func (s *Service) Version(n int) (*Version, error) {
	raw, err := s.st.Get(store.BucketPrivacy, versionKey(n))
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var v Version
	if err := json.Unmarshal(raw, &v); err != nil || v.N != n {
		return nil, fmt.Errorf("privacy: version %d: %w", n, store.ErrCorrupted)
	}
	return &v, nil
}

// Current returns the version in force; ErrNoNotice before the first.
// The version is read once and kept: every sign-in and every page of the
// user page asks for it. The caller does not change it.
func (s *Service) Current() (*Version, error) {
	if v := s.cur.Load(); v != nil {
		return v, nil
	}
	ns, err := s.versions()
	if err != nil {
		return nil, err
	}
	if len(ns) == 0 {
		return nil, ErrNoNotice
	}
	v, err := s.Version(ns[len(ns)-1])
	if err != nil {
		return nil, err
	}
	s.cur.CompareAndSwap(nil, v)
	return v, nil
}

func (s *Service) current() (*Version, error) {
	v, err := s.Current()
	if errors.Is(err, ErrNoNotice) {
		return nil, nil
	}
	return v, err
}

// Versions lists the published versions, the newest first.
func (s *Service) Versions() ([]VersionInfo, error) {
	ns, err := s.versions()
	if err != nil {
		return nil, err
	}
	out := make([]VersionInfo, 0, len(ns))
	for i := len(ns) - 1; i >= 0; i-- {
		v, err := s.Version(ns[i])
		if err != nil {
			return nil, err
		}
		out = append(out, v.Info())
	}
	return out, nil
}

// inputs returns the current inputs of the automatic sections and the
// basis they come from.
func (s *Service) inputs(ctx context.Context) (Inputs, Basis, error) {
	b, err := s.basis(ctx)
	if err != nil {
		return Inputs{}, Basis{}, err
	}
	t, err := s.Terms()
	if err != nil {
		return Inputs{}, Basis{}, err
	}
	controller := t.ControllerName
	if controller == "" {
		controller = b.OrgName
	}
	in := Inputs{
		Mode: s.config().Mode, Controller: controller, Address: t.ControllerAddress, Contact: t.Contact,
		Fields: b.Fields, Recipients: b.Recipients, Linux: b.Linux, AppPasswords: b.AppPasswords, Notifiers: b.Notifiers,
		InactivityNotifiers: b.InactivityNotifiers,
		GraceDays:           t.GraceDays, AnonymiseAfterDays: t.AnonymiseAfterDays, ChangeNoticeDays: t.ChangeNoticeDays,
		BackupDays: b.BackupDays, BrowserDays: b.BrowserDays, Approvals: b.Approvals, Systems: b.Systems,
		Receivers: b.Receivers, Places: b.Places, Law: LawCountry, Lockdown: b.Lockdown, Pause: b.Approvals,
		EventDays: t.SigninHistoryDays, Failures: b.FailureLocks, Inactivity: b.InactivityLock,
	}
	if in.Mode == ModeStandalone { // elsewhere the log has no data of people
		in.ValueDays = t.ChangeValuesDays
	} else {
		in.Names = true
	}
	if in.Fields == nil {
		in.Fields = []Field{}
	}
	if in.Recipients == nil {
		in.Recipients = []Recipient{}
	}
	return in, b, nil
}

// Notice returns what the console shows of the notice.
func (s *Service) Notice(ctx context.Context) (NoticeState, error) {
	cur, err := s.current()
	if err != nil {
		return NoticeState{}, err
	}
	draft, err := s.draft(cur)
	if err != nil {
		return NoticeState{}, err
	}
	in, b, err := s.inputs(ctx)
	if err != nil {
		return NoticeState{}, err
	}
	st := NoticeState{Draft: draft, Next: 1, People: b.People, Preview: map[string]Doc{}, Missing: in.missing()}
	if s.config().Fixed {
		saved, err := s.savedDraft(cur)
		if err != nil {
			return NoticeState{}, err
		}
		st.Fixed = true
		if saved != (Texts{}) {
			st.Saved = &saved
		}
	}
	for _, lang := range Langs {
		d, err := render(lang, in, draft)
		if err != nil {
			return NoticeState{}, err
		}
		st.Preview[lang] = d
	}
	if cur != nil {
		info := cur.Info()
		st.Current, st.Next = &info, cur.N+1
		st.Reasons = changed(cur.Inputs, in)
		if draft != cur.Texts {
			st.Reasons = append(st.Reasons, ReasonText)
		}
		st.Stale = len(st.Reasons) > 0
		if st.Read, err = s.readCount(cur.N); err != nil {
			return NoticeState{}, err
		}
	}
	return st, nil
}

// Publish makes the draft with the current settings version n, the next
// one. Everyone reads it at the next sign-in to the user page. A number
// that is not the next one (a second click, another tab) is refused with
// ErrOldVersion, a notice that would not change with ErrUnchanged, and
// one that does not say who processes the data with an IncompleteError; the
// version in force stays.
func (s *Service) Publish(ctx context.Context, by string, n int) (VersionInfo, error) {
	in, _, err := s.inputs(ctx)
	if err != nil {
		return VersionInfo{}, err
	}
	if missing := in.missing(); len(missing) > 0 {
		return VersionInfo{}, &IncompleteError{Missing: missing}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.current()
	if err != nil {
		return VersionInfo{}, err
	}
	draft, err := s.draft(cur)
	if err != nil {
		return VersionInfo{}, err
	}
	v := Version{N: 1, Published: s.now().UTC().Truncate(time.Second), By: by, Inputs: in, Texts: draft, Docs: map[string]Doc{}}
	if cur != nil {
		v.N = cur.N + 1
	}
	if n != v.N {
		return VersionInfo{}, ErrOldVersion
	}
	if cur != nil && len(changed(cur.Inputs, in)) == 0 && draft == cur.Texts {
		return VersionInfo{}, ErrUnchanged
	}
	for _, lang := range Langs {
		if v.Docs[lang], err = render(lang, in, draft); err != nil {
			return VersionInfo{}, err
		}
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return VersionInfo{}, err
	}
	if err := s.st.Put(store.BucketPrivacy, versionKey(v.N), raw); err != nil {
		return VersionInfo{}, err
	}
	s.cur.Store(&v)
	s.ev.Emit(events.Event{Event: events.NoticePublished, Level: events.LevelMedium,
		Data: map[string]any{"version": v.N, "by": by}})
	return v.Info(), nil
}

// Account names a person for the records of acknowledgement.
type Account struct {
	// Key is the account key (the key of the 2FA and the own password).
	Key string
	// Name is the user name shown in the export.
	Name string
}

// Ack is one acknowledgement: the version and when.
type Ack struct {
	Version int       `json:"version"`
	At      time.Time `json:"at"`
}

// ackRecord holds the acknowledgements of one account.
type ackRecord struct {
	Name string `json:"name"`
	Acks []Ack  `json:"acks"`
}

func (s *Service) ackRecord(key string) (ackRecord, error) {
	raw, err := s.st.Get(store.BucketNoticeAcks, key)
	if errors.Is(err, store.ErrNotFound) {
		return ackRecord{}, nil
	}
	if err != nil {
		return ackRecord{}, err
	}
	var r ackRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return ackRecord{}, fmt.Errorf("privacy: acknowledgements: %w", store.ErrCorrupted)
	}
	return r, nil
}

// Pending returns the version the account has to read first: 0 when
// nothing is published or the account has read the current version.
func (s *Service) Pending(key string) (int, error) {
	cur, err := s.current()
	if err != nil || cur == nil {
		return 0, err
	}
	r, err := s.ackRecord(key)
	if err != nil {
		return 0, err
	}
	for _, a := range r.Acks {
		if a.Version == cur.N {
			return 0, nil
		}
	}
	return cur.N, nil
}

// KnowsBrowsers reports whether the account has read a version of the
// notice that says its browsers are kept for days, or for longer: only then
// is a key kept in its browser (SPEC §39.10).
func (s *Service) KnowsBrowsers(key string, days int) (bool, error) {
	if key == "" || days <= 0 {
		return false, nil
	}
	r, err := s.ackRecord(key)
	if err != nil {
		return false, err
	}
	for i := len(r.Acks) - 1; i >= 0; i-- {
		v, err := s.Version(r.Acks[i].Version)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if v.Inputs.BrowserDays >= days {
			return true, nil
		}
	}
	return false, nil
}

// Acknowledge records that the account read version n. n must be the
// current version: a person who read an older page reads the new one.
// A second acknowledgement of the same version changes nothing.
func (s *Service) Acknowledge(a Account, n int) error {
	if a.Key == "" {
		return fmt.Errorf("%w: no account", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur, err := s.current()
	if err != nil {
		return err
	}
	if cur == nil {
		return ErrNoNotice
	}
	if n != cur.N {
		return ErrOldVersion
	}
	r, err := s.ackRecord(a.Key)
	if err != nil {
		return err
	}
	for _, x := range r.Acks {
		if x.Version == n {
			return nil
		}
	}
	r.Name = a.Name
	r.Acks = append(r.Acks, Ack{Version: n, At: s.now().UTC().Truncate(time.Second)})
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := s.st.Put(store.BucketNoticeAcks, a.Key, raw); err != nil {
		return err
	}
	s.ev.Emit(events.Event{Event: events.NoticeAcknowledged, Level: events.LevelLow, Account: a.Name,
		Data: map[string]any{"account": a.Name, "version": n}})
	return nil
}

// readCount counts the accounts that acknowledged version n.
func (s *Service) readCount(n int) (int, error) {
	read, err := s.readers(n)
	return len(read), err
}

// AckFilter selects the records of acknowledgement to export: one version
// or one person (by user name), exactly one of them.
type AckFilter struct {
	Version int
	Account string
	// Key is the account key of Account when it is known: the records of
	// the account are found under any of its names.
	Key string
}

// AcksCSV exports the records of acknowledgement as CSV: user name,
// version, time (RFC 3339, UTC), sorted by user name and version. It
// returns the number of rows. The export is written to the log of actions
// with personal data of every person in it, with the actor of ctx.
func (s *Service) AcksCSV(ctx context.Context, f AckFilter) ([]byte, int, error) {
	if (f.Version > 0) == (f.Account != "") {
		return nil, 0, fmt.Errorf("%w: choose one version or one person", ErrInvalid)
	}
	if f.Version > 0 {
		if _, err := s.Version(f.Version); err != nil {
			return nil, 0, err
		}
	}
	var rows []ackRow
	var keys []string
	err := s.st.ForEach(store.BucketNoticeAcks, func(key string, raw []byte) error {
		var r ackRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("privacy: acknowledgements: %w", store.ErrCorrupted)
		}
		if f.Account != "" && !strings.EqualFold(r.Name, f.Account) && (f.Key == "" || key != f.Key) {
			return nil
		}
		found := false
		for _, a := range r.Acks {
			if f.Version == 0 || a.Version == f.Version {
				rows = append(rows, ackRow{r.Name, a})
				found = true
			}
		}
		if found {
			keys = append(keys, key)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	out, err := writeAcks(rows)
	if err != nil {
		return nil, 0, err
	}
	actor := ActorOf(ctx)
	for _, k := range keys {
		if err := s.plog.Record(k, LogEntry{Action: ActExport, What: []string{ExportAcks}, By: actor.By, Role: actor.Role, Purpose: PurposeRecords}); err != nil {
			return nil, 0, fmt.Errorf("privacy: log of the export: %w", err)
		}
	}
	return out, len(rows), nil
}

// ackRow is a row of the export of acknowledgements.
type ackRow struct {
	name string
	ack  Ack
}

// writeAcks writes the rows of acknowledgements as CSV, sorted by user
// name and version.
func writeAcks(rows []ackRow) ([]byte, error) {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].name != rows[j].name {
			return rows[i].name < rows[j].name
		}
		return rows[i].ack.Version < rows[j].ack.Version
	})
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write([]string{"account", "version", "acknowledged_at"}); err != nil {
		return nil, err
	}
	for _, r := range rows {
		if err := w.Write([]string{csvText(r.name), strconv.Itoa(r.ack.Version), r.ack.At.UTC().Format(time.RFC3339)}); err != nil {
			return nil, err
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
