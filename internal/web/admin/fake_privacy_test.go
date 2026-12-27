package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// fakePrivacy is the personal data section of a core in vault or
// standalone.
type fakePrivacy struct {
	state core.NoticeAdmin
	// draft is the last draft the panel saved.
	draft *core.NoticeTexts
	// published is the number of the last version the panel published.
	published int
	// csv is the answer of an export of acknowledgements.
	csv []byte
	// unread are the people who have not read the version in force; outside
	// counts those who cannot sign in to the user page.
	unread  []core.NoticeReader
	outside int
	// requests are the data requests; closedMore adds closed requests to
	// the count of the list.
	requests   []core.DataRequest
	closedMore int
	// log holds the log of each account; logTotal is the number of
	// entries the log reports when it is larger than the entries kept.
	log      map[string][]core.LogEntry
	logTotal int
	// planned is the planned deletion; postponed and confirmed record
	// what the panel asked of it.
	planned   core.PlannedView
	postponed []string
	confirmed int
	// stale refuses a confirmation: the copies are not current.
	stale bool
	// recipients are the recipients of data of people.
	recipients core.Recipients
	// breaches are kept by fake_breach_test.go.
	breaches fakeBreaches
}

// Texts of the administrator in the mockups.
var (
	mockupIntro = core.NoticeLang{
		UK: "Example Org веде облік працівників і дає їм доступ до робочих застосунків. Тут описано, які ваші дані для цього потрібні, звідки вони, кому передаються і скільки зберігаються.",
		EN: "Example Org keeps a record of its employees and gives them access to work applications. This notice describes which of your data this needs, where it comes from, who receives it and how long it is kept.",
	}
	mockupWhere  = core.NoticeLang{UK: "На сервері організації в Україні.", EN: "On a server of the organisation in Ukraine."} //nolint:misspell // the text of the mockup
	mockupAbroad = core.NoticeLang{UK: "Не передаються.", EN: "Not transferred."}
)

// sampleNotice returns the state of the notice in the mockups: version 3
// in force, out of date after a change of the grace period.
func sampleNotice(t *testing.T) core.NoticeAdmin {
	t.Helper()
	preview := map[string]core.NoticeDoc{}
	for _, lang := range []string{"uk", "en"} {
		raw, err := os.ReadFile(filepath.Join("..", "portal", "testdata", "notice-"+lang+".json"))
		if err != nil {
			t.Fatal(err)
		}
		var n core.Notice
		if err := json.Unmarshal(raw, &n); err != nil {
			t.Fatal(err)
		}
		preview[lang] = n.Doc
	}
	versions := []core.NoticeVersion{
		{N: 3, Published: time.Date(2026, 10, 1, 9, 0, 0, 0, time.UTC), By: testUser},
		{N: 2, Published: time.Date(2026, 3, 3, 9, 0, 0, 0, time.UTC), By: testUser},
		{N: 1, Published: time.Date(2026, 1, 12, 9, 0, 0, 0, time.UTC), By: testUser},
	}
	return core.NoticeAdmin{
		Draft:   core.NoticeTexts{Intro: mockupIntro, Where: mockupWhere, Abroad: mockupAbroad},
		Current: &versions[0], Next: 4, Stale: true, Reasons: []string{core.ReasonGrace},
		Read: 1180, People: 1241,
		Preview: preview, Versions: versions, URL: "https://passwords.example.org",
	}
}

// withPrivacy gives the core the personal data section of the mockups.
func (e *env) withPrivacy() *env {
	st := sampleNotice(e.t)
	e.core.set(func(f *fakeCore) {
		f.privacy = &fakePrivacy{state: st, csv: []byte("account,version,read\r\nj.smith,3,2026-10-02T08:00:00Z\r\n"),
			requests: sampleRequests(), closedMore: 14, log: map[string][]core.LogEntry{"o.koval": sampleLog()}, logTotal: 23}
	})
	return e
}

// mockupToday is the day of the mockups of the requests and of the log.
var mockupToday = time.Date(2026, 12, 14, 10, 0, 0, 0, time.Local)

// sampleRequests are the open requests of the mockups.
func sampleRequests() []core.DataRequest {
	day := func(m time.Month, d int) time.Time { return time.Date(2026, m, d, 12, 0, 0, 0, time.Local) }
	return []core.DataRequest{
		{ID: "r1", Account: "t.melnyk", Name: "Taras Melnyk", DirID: "u-melnyk", Type: core.RequestCopy, Source: core.SourceLetter,
			Note: "Лист поштою, вхідний № 245", Created: day(12, 1), Consider: "2026-12-15", Due: "2026-12-31"},
		{ID: "r2", Account: "i.bondar", Name: "Iryna Bondar", DirID: "u-bondar", Type: core.RequestObject, Source: core.SourcePage,
			Comment: "Не надсилайте мій телефон у чат.", Created: day(12, 8), Consider: "2026-12-18", Due: "2027-01-07"},
		{ID: "r3", Account: "o.koval", Name: "Olena Koval", DirID: "u-koval", Type: core.RequestRectify, Source: core.SourcePage,
			Comment: "Посада вказана неправильно: має бути «Головний бухгалтер».", Created: day(12, 12), Consider: "2026-12-22", Due: "2027-01-11"},
	}
}

// sampleLog is the first page of the log of o.koval in the mockup.
func sampleLog() []core.LogEntry {
	at := func(y int, m time.Month, d, hh, mm int) time.Time {
		return time.Date(y, m, d, hh, mm, 0, 0, time.Local)
	}
	return []core.LogEntry{
		{Time: at(2026, 12, 14, 9, 20), Action: core.LogView, By: testUser, Role: core.RoleAdmin, Purpose: core.PurposeAccount},
		{Time: at(2026, 12, 12, 14, 2), Action: core.LogChange, What: []string{"title"}, By: testUser, Role: core.RoleAdmin, Purpose: core.PurposeRequest,
			Request: &core.LogRequest{ID: "r3", Type: core.RequestRectify, Created: at(2026, 12, 12, 12, 0)}},
		{Time: at(2026, 12, 10, 11, 5), Action: core.LogExport, What: []string{"acknowledgements"}, By: testUser, Role: core.RoleAdmin, Purpose: core.PurposeRecords},
		{Time: at(2024, 3, 3, 10, 0), Action: core.LogChange, What: []string{"telephoneNumber"}, Purpose: core.PurposeRecords},
		{Time: at(2023, 3, 1, 8, 40), Action: core.LogCollect, What: []string{"record"}, By: testUser, Role: core.RoleAdmin, Purpose: core.PurposeRecords},
	}
}

// privacyRead checks a read of the section as the core does: the session,
// the section and the role.
func (f *fakeCore) privacyRead(who core.Caller, call string) error {
	if err := f.read(who, call); err != nil {
		return err
	}
	return f.privacyAllowed()
}

func (f *fakeCore) privacyAllowed() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case f.privacy == nil:
		return coreError(http.StatusNotFound, "not_found")
	case f.role != core.RoleAdmin:
		return coreError(http.StatusForbidden, "forbidden")
	}
	return nil
}

func (f *fakeCore) AdminNotice(_ context.Context, who core.Caller) (core.NoticeAdmin, error) {
	if err := f.privacyRead(who, "notice"); err != nil {
		return core.NoticeAdmin{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.privacy.state, nil
}

func (f *fakeCore) AdminNoticeDraft(_ context.Context, who core.Caller, texts core.NoticeTexts) (core.NoticeAdmin, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused notice-draft")
		return core.NoticeAdmin{}, err
	}
	if err := f.act(who, "notice-draft", core.RoleAdmin, false); err != nil {
		return core.NoticeAdmin{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.privacy.draft = &texts
	f.privacy.state.Draft = texts
	return f.privacy.state, nil
}

func (f *fakeCore) AdminNoticePublish(_ context.Context, who core.Caller, version int, code string) (core.NoticeVersion, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused notice-publish")
		return core.NoticeVersion{}, err
	}
	if err := f.act(who, "notice-publish "+strconv.Itoa(version), core.RoleAdmin, false); err != nil {
		return core.NoticeVersion{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	st := &f.privacy.state
	switch {
	case code != testCode:
		return core.NoticeVersion{}, coreError(http.StatusForbidden, "invalid_code")
	case len(st.Missing) > 0:
		return core.NoticeVersion{}, coreError(http.StatusConflict, "notice_incomplete")
	case version != st.Next:
		return core.NoticeVersion{}, coreError(http.StatusConflict, "notice_changed")
	case st.Current != nil && !st.Stale:
		return core.NoticeVersion{}, coreError(http.StatusConflict, "unchanged")
	}
	v := core.NoticeVersion{N: version, Published: testNow, By: testUser}
	f.privacy.published = version
	st.Current, st.Next, st.Stale, st.Reasons = &v, version+1, false, nil
	st.Versions = append([]core.NoticeVersion{v}, st.Versions...)
	return v, nil
}

func (f *fakeCore) AdminNoticeCurrent(_ context.Context, who core.Caller, lang string) (core.Notice, error) {
	if err := f.privacyRead(who, "notice-current "+lang); err != nil {
		return core.Notice{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	st := &f.privacy.state
	if st.Current == nil {
		return core.Notice{}, coreError(http.StatusNotFound, "no_notice")
	}
	return core.Notice{Version: st.Current.N, Published: st.Current.Published, Doc: st.Preview[lang]}, nil
}

func (f *fakeCore) AdminNoticeFile(_ context.Context, who core.Caller, lang string) ([]byte, error) {
	if err := f.privacyRead(who, "notice-file "+lang); err != nil {
		return nil, err
	}
	return []byte(`<!doctype html><html lang="` + lang + `">`), nil
}

func (f *fakeCore) AdminNoticeUnread(_ context.Context, who core.Caller, page int) (core.NoticeUnread, error) {
	if err := f.privacyRead(who, "notice-unread "+strconv.Itoa(page)); err != nil {
		return core.NoticeUnread{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	const perPage = 50
	out := core.NoticeUnread{Total: len(f.privacy.unread), Page: page, PerPage: perPage, Outside: f.privacy.outside, URL: f.privacy.state.URL}
	if c := f.privacy.state.Current; c != nil {
		out.Version = c.N
	}
	from := min((page-1)*perPage, len(f.privacy.unread))
	out.Items = f.privacy.unread[from:min(from+perPage, len(f.privacy.unread))]
	return out, nil
}

func (f *fakeCore) AdminNoticeUnreadCSV(_ context.Context, who core.Caller, code string) ([]byte, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused notice-unread")
		return nil, err
	}
	if err := f.act(who, "notice-unread export", core.RoleAdmin, false); err != nil {
		return nil, err
	}
	if code != testCode {
		return nil, coreError(http.StatusForbidden, "invalid_code")
	}
	return []byte("account,name\r\nt.melnyk,Taras Melnyk\r\n"), nil
}

func (f *fakeCore) AdminAcknowledgements(_ context.Context, who core.Caller, version int, account, code string) ([]byte, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused acks")
		return nil, err
	}
	if err := f.act(who, "acks "+strconv.Itoa(version)+" "+account, core.RoleAdmin, false); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if code != testCode {
		return nil, coreError(http.StatusForbidden, "invalid_code")
	}
	if version > 0 && !slices.ContainsFunc(f.privacy.state.Versions, func(v core.NoticeVersion) bool { return v.N == version }) {
		return nil, coreError(http.StatusNotFound, "not_found")
	}
	return f.privacy.csv, nil
}

func (f *fakeCore) AdminRequests(_ context.Context, who core.Caller, state string) (core.DataRequests, error) {
	if err := f.privacyRead(who, "requests "+state); err != nil {
		return core.DataRequests{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := core.DataRequests{Closed: f.privacy.closedMore}
	for _, q := range f.privacy.requests {
		if q.Open() {
			out.Open++
		} else {
			out.Closed++
		}
		if q.Open() == (state == core.RequestsOpen) {
			out.Items = append(out.Items, q)
		}
	}
	return out, nil
}

func (f *fakeCore) AdminRequest(_ context.Context, who core.Caller, id string) (core.DataRequest, error) {
	if err := f.privacyRead(who, "request "+id); err != nil {
		return core.DataRequest{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, q := range f.privacy.requests {
		if q.ID == id {
			return q, nil
		}
	}
	return core.DataRequest{}, coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminRequestRegister(_ context.Context, who core.Caller, in core.DataRequestNew) (core.DataRequest, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused request-register")
		return core.DataRequest{}, err
	}
	if err := f.act(who, "request-register "+in.Account+" "+in.Type+" "+in.Received, core.RoleAdmin, false); err != nil {
		return core.DataRequest{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if in.Account == "nobody" {
		return core.DataRequest{}, coreError(http.StatusNotFound, "not_found")
	}
	for _, q := range f.privacy.requests {
		if q.Account == in.Account && q.Type == in.Type && q.Open() {
			return core.DataRequest{}, coreError(http.StatusConflict, "request_open")
		}
	}
	q := core.DataRequest{ID: "r" + strconv.Itoa(len(f.privacy.requests)+1), Account: in.Account, Type: in.Type, Source: core.SourceLetter,
		Note: in.Note, Comment: in.Comment, Created: testNow, Consider: "2026-12-24", Due: "2027-01-09"}
	f.privacy.requests = append(f.privacy.requests, q)
	return q, nil
}

func (f *fakeCore) AdminRequestClose(_ context.Context, who core.Caller, id, outcome, answer string) (core.DataRequest, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused request-close")
		return core.DataRequest{}, err
	}
	if err := f.act(who, "request-close "+id+" "+outcome, core.RoleAdmin, false); err != nil {
		return core.DataRequest{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.privacy.requests {
		q := &f.privacy.requests[i]
		if q.ID != id {
			continue
		}
		switch {
		case !q.Open():
			return core.DataRequest{}, coreError(http.StatusConflict, "request_closed")
		case q.Type == core.RequestCopy && outcome == core.OutcomeDone,
			q.Type != core.RequestCopy && q.Source == core.SourcePage && answer == "":
			return core.DataRequest{}, coreError(http.StatusBadRequest, "bad_request")
		}
		closed := testNow
		q.Closed, q.Outcome, q.Answer = &closed, outcome, answer
		if q.Type == core.RequestCopy {
			q.Answer = ""
		}
		return *q, nil
	}
	return core.DataRequest{}, coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminCopyForm(_ context.Context, who core.Caller, id, lang, code string) (core.DataRequest, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused copy-form")
		return core.DataRequest{}, err
	}
	if err := f.act(who, "copy-form "+id+" "+lang, core.RoleAdmin, false); err != nil {
		return core.DataRequest{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if code != testCode {
		return core.DataRequest{}, coreError(http.StatusForbidden, "invalid_code")
	}
	for i := range f.privacy.requests {
		q := &f.privacy.requests[i]
		if q.ID != id {
			continue
		}
		switch {
		case !q.Open():
			return core.DataRequest{}, coreError(http.StatusConflict, "request_closed")
		case q.Type != core.RequestCopy:
			return core.DataRequest{}, coreError(http.StatusBadRequest, "bad_request")
		}
		closed, until := testNow, testNow.Add(7*24*time.Hour)
		q.Closed, q.Outcome, q.ClosedBy = &closed, core.OutcomeDone, who.Session
		q.Copy, q.CopyUntil, q.CopyLang = core.CopyReady, &until, lang
		return *q, nil
	}
	return core.DataRequest{}, coreError(http.StatusNotFound, "not_found")
}

// fakeCopy is the copy of data the fake hands over.
const fakeCopy = "<!doctype html><title>Copy of data</title>"

func (f *fakeCore) AdminCopyFile(_ context.Context, who core.Caller, id, code string) ([]byte, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused copy-file")
		return nil, err
	}
	if err := f.act(who, "copy-file "+id, core.RoleAdmin, false); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if code != testCode {
		return nil, coreError(http.StatusForbidden, "invalid_code")
	}
	for _, q := range f.privacy.requests {
		if q.ID == id && q.Source == core.SourceLetter && q.Copy == core.CopyReady {
			return []byte(fakeCopy), nil
		}
	}
	return nil, coreError(http.StatusNotFound, "no_copy")
}

// AdminLogSeals returns the seals a test set; without any the log matches.
func (f *fakeCore) AdminLogSeals(_ context.Context, who core.Caller) (core.LogSeals, error) {
	if err := f.read(who, "log seals"); err != nil {
		return core.LogSeals{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.role != core.RoleAdmin {
		return core.LogSeals{}, coreError(http.StatusForbidden, "forbidden")
	}
	return f.seals, nil
}

func (f *fakeCore) AdminVerifyLog(_ context.Context, who core.Caller) (core.LogCheck, error) {
	if err := f.read(who, "log verify"); err != nil {
		return core.LogCheck{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.role != core.RoleAdmin {
		return core.LogCheck{}, coreError(http.StatusForbidden, "forbidden")
	}
	if f.failLogVerify != nil {
		return core.LogCheck{}, f.failLogVerify
	}
	if f.seals.Check == nil {
		return core.LogCheck{OK: true}, nil
	}
	return *f.seals.Check, nil
}

func (f *fakeCore) AdminUserLog(_ context.Context, who core.Caller, account string, page int) (core.PrivacyLog, error) {
	if err := f.read(who, "log "+account+" "+strconv.Itoa(page)); err != nil {
		return core.PrivacyLog{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.role != core.RoleAdmin {
		return core.PrivacyLog{}, coreError(http.StatusForbidden, "forbidden")
	}
	if f.privacy == nil {
		return core.PrivacyLog{}, errNoStore
	}
	all := f.privacy.log[account]
	total := max(len(all), f.privacy.logTotal)
	from := min((page-1)*core.LogPageSize, len(all))
	return core.PrivacyLog{Account: account, Total: total, Entries: all[from:min(from+core.LogPageSize, len(all))]}, nil
}

func (f *fakeCore) AdminPlanned(_ context.Context, who core.Caller) (core.PlannedView, error) {
	if err := f.privacyRead(who, "planned"); err != nil {
		return core.PlannedView{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.privacy.planned, nil
}

func (f *fakeCore) AdminPostpone(_ context.Context, who core.Caller, id string, days int, reason string) (core.Planned, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused postpone")
		return core.Planned{}, err
	}
	if err := f.act(who, "postpone "+id+" "+strconv.Itoa(days), core.RoleAdmin, false); err != nil {
		return core.Planned{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	v := &f.privacy.planned
	if days < 1 || days > v.PostponeMax || reason == "" {
		return core.Planned{}, coreError(http.StatusBadRequest, "bad_request")
	}
	for i := range v.Items {
		s := &v.Items[i]
		if s.ID == id {
			s.Postponed = &core.Postponement{Until: s.At.AddDate(0, 0, days), Reason: reason, By: testUser, At: testNow}
			f.privacy.postponed = append(f.privacy.postponed, id+" "+reason)
			return *s, nil
		}
	}
	return core.Planned{}, coreError(http.StatusNotFound, "not_found")
}

func (f *fakeCore) AdminConfirmHeld(_ context.Context, who core.Caller, token, code string) (core.HeldResult, error) {
	if err := f.privacyAllowed(); err != nil {
		_ = f.note(who, "refused confirm-held")
		return core.HeldResult{}, err
	}
	if err := f.act(who, "confirm-held "+token, core.RoleAdmin, false); err != nil {
		return core.HeldResult{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	v := &f.privacy.planned
	switch {
	case code != testCode:
		return core.HeldResult{}, coreError(http.StatusForbidden, "invalid_code")
	case v.Held == nil || v.Held.Token != token:
		return core.HeldResult{}, coreError(http.StatusConflict, "held_changed")
	case f.privacy.stale:
		return core.HeldResult{}, coreError(http.StatusServiceUnavailable, "copies_stale")
	}
	res := core.HeldResult{}
	for _, s := range v.Held.Items {
		switch {
		case s.Postponed != nil:
			res.Skipped++
		case s.Step == core.StepSecrets:
			res.Secrets++
		default:
			res.Anonymised++
		}
	}
	v.Held = nil
	f.privacy.confirmed++
	return res, nil
}

// privacyState returns a copy of what the panel asked of the planned
// deletion.
func (f *fakeCore) privacyState() fakePrivacy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return fakePrivacy{postponed: slices.Clone(f.privacy.postponed), confirmed: f.privacy.confirmed}
}
