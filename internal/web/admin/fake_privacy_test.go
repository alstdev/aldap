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
	// noController makes a publish fail as without a named controller.
	noController bool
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
		Read: 1180, People: 1241, Channels: []string{"telegram", "email"},
		Preview: preview, Versions: versions, URL: "https://passwords.example.org/notice",
	}
}

// withPrivacy gives the core the personal data section of the mockups.
func (e *env) withPrivacy() *env {
	st := sampleNotice(e.t)
	e.core.set(func(f *fakeCore) {
		f.privacy = &fakePrivacy{state: st, csv: []byte("account,version,read\r\nj.smith,3,2026-10-02T08:00:00Z\r\n")}
	})
	return e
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
	case f.privacy.noController:
		return core.NoticeVersion{}, coreError(http.StatusConflict, "controller_required")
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
