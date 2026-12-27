package webapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/privacy"
	"aldap/internal/totp"
	"aldap/internal/web/core"
)

// The journal of fakePrivacy: breaches by id, the exports of the register
// and the mark of the backup.

func (f *fakePrivacy) Breaches(context.Context) (api.Breaches, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := api.Breaches{Items: []privacy.Breach{}}
	for _, b := range f.breaches {
		out.Items = append(out.Items, *b)
	}
	slices.SortFunc(out.Items, func(a, b privacy.Breach) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}

func (f *fakePrivacy) Breach(_ context.Context, id string) (privacy.Breach, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.breaches[id]
	if !ok {
		return privacy.Breach{}, privacy.ErrNotFound
	}
	return *b, nil
}

func (f *fakePrivacy) CreateBreach(_ context.Context, in privacy.BreachFacts, by string) (privacy.Breach, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if strings.TrimSpace(in.What) == "" || in.Found.IsZero() {
		return privacy.Breach{}, fmt.Errorf("%w: tell what happened", privacy.ErrInvalid)
	}
	if f.breaches == nil {
		f.breaches = map[string]*privacy.Breach{}
	}
	b := &privacy.Breach{ID: fmt.Sprintf("%016x", len(f.breaches)+1), BreachFacts: in, CreatedBy: by}
	f.breaches[b.ID] = b
	return *b, nil
}

func (f *fakePrivacy) PatchBreach(_ context.Context, id string, in api.BreachPatch, by string) (privacy.Breach, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.breaches[id]
	if !ok {
		return privacy.Breach{}, privacy.ErrNotFound
	}
	if in.Summary != nil {
		if !b.Open() {
			return privacy.Breach{}, privacy.ErrBreachClosed
		}
		if strings.TrimSpace(*in.Summary) == "" {
			return privacy.Breach{}, fmt.Errorf("%w: a summary is required", privacy.ErrInvalid)
		}
		at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
		b.Closed, b.ClosedBy, b.Summary = &at, by, *in.Summary
		return *b, nil
	}
	if in.People != nil {
		b.People = *in.People
	}
	b.UpdatedBy = by
	return *b, nil
}

func (f *fakePrivacy) Register(_ context.Context, lang, by string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.exports = append(f.exports, "register "+lang+" "+by)
	return []byte("# Register (" + lang + ")\n"), nil
}

func (f *fakePrivacy) Recipients(context.Context) (api.Recipients, error) {
	return api.Recipients{Items: []api.Recipient{{Recipient: config.Recipient{Kind: config.RecipientApp, Name: "wiki", Path: "profile.wiki", Problem: config.PlaceMissing},
		Title: "Wiki", Key: "profile.wiki.data_location", Form: true, Refused: 3}}}, nil
}

func (f *fakePrivacy) Compliance(context.Context) (api.Compliance, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	state := privacy.StateUnmarked
	if f.backup != nil {
		state = privacy.StateDone
	}
	return api.Compliance{Items: []privacy.ComplianceItem{
		{ID: privacy.CheckRegister, State: privacy.StateAction},
		{ID: privacy.CheckBackup, State: state, Marked: f.backup},
	}}, nil
}

func (f *fakePrivacy) MarkBackup(_ context.Context, by string) (privacy.Mark, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.backup = &privacy.Mark{At: time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC), By: by}
	return *f.backup, nil
}

// TestBreaches_Console is scenarios 239 and 240 on the web API: the role
// admin records, changes and closes a breach, a closed one is not closed
// twice; the register is exported in a language with a fresh 2FA code;
// the backup is marked. The actions name the breach by its id only.
func TestBreaches_Console(t *testing.T) {
	p := newFakePrivacy(0)
	e, dir := dirEnv(t, withPrivacy(p))
	op := &fakeAdmin{key: "k-op", name: "olga", role: operator, enrolled: true}
	dir.add(op)
	opSession := e.sessionOf(op)
	for _, c := range []struct{ method, path string }{
		{"GET", "privacy/breaches"}, {"POST", "privacy/breaches"}, {"GET", "privacy/breaches/0000000000000001"},
		{"PATCH", "privacy/breaches/0000000000000001"}, {"POST", "privacy/breaches/0000000000000001/close"},
		{"POST", "privacy/register"}, {"GET", "privacy/compliance"}, {"POST", "privacy/compliance/backup"},
	} {
		if r := e.as(opSession, c.method, c.path, nil); r.status != http.StatusForbidden {
			t.Errorf("operator %s %s: %d %s", c.method, c.path, r.status, r.body)
		}
	}
	l := e.login()
	if r := e.as(l, "POST", "privacy/breaches", privacy.BreachFacts{Found: time.Now()}); r.status != http.StatusBadRequest {
		t.Errorf("without what: %d %s", r.status, r.body)
	}
	secret := "A laptop with the list of the sales department"
	var b privacy.Breach
	if r := e.as(l, "POST", "privacy/breaches", privacy.BreachFacts{What: secret, Found: time.Now(), People: 140}); r.status != http.StatusOK ||
		json.Unmarshal(r.body, &b) != nil || b.ID == "" || b.CreatedBy != "rescue" {
		t.Fatalf("create: %d %s", r.status, r.body)
	}
	var list api.Breaches
	if r := e.as(l, "GET", "privacy/breaches", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &list) != nil || len(list.Items) != 1 {
		t.Fatalf("list: %d %s", r.status, r.body)
	}
	people := 3
	if r := e.as(l, "PATCH", "privacy/breaches/"+b.ID, privacy.BreachEdit{People: &people}); r.status != http.StatusOK ||
		json.Unmarshal(r.body, &b) != nil || b.People != 3 {
		t.Fatalf("update: %d %s", r.status, r.body)
	}
	// The web edit carries no summary: an unknown key is refused.
	if r := e.as(l, "PATCH", "privacy/breaches/"+b.ID, map[string]string{"summary": "x"}); r.status != http.StatusBadRequest {
		t.Errorf("summary in an edit: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "privacy/breaches/ffffffffffffffff", nil); r.status != http.StatusNotFound {
		t.Errorf("unknown: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/breaches/"+b.ID+"/close", BreachCloseRequest{Summary: " "}); r.status != http.StatusBadRequest {
		t.Errorf("close without a summary: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/breaches/"+b.ID+"/close", BreachCloseRequest{Summary: "Found"}); r.status != http.StatusOK ||
		json.Unmarshal(r.body, &b) != nil || b.Open() {
		t.Fatalf("close: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/breaches/"+b.ID+"/close", BreachCloseRequest{Summary: "Again"}); r.status != http.StatusConflict || r.code() != "breach_closed" {
		t.Errorf("second close: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "privacy/breaches/"+b.ID, nil); r.status != http.StatusOK || !strings.Contains(string(r.body), `"summary":"Found"`) {
		t.Errorf("read: %d %s", r.status, r.body)
	}

	// The register: a language and a fresh code each time.
	if r := e.as(l, "POST", "privacy/register", RegisterRequest{Lang: "de", Code: e.code()}); r.status != http.StatusBadRequest {
		t.Errorf("bad language: %d %s", r.status, r.body)
	}
	if r := e.as(l, "POST", "privacy/register", RegisterRequest{Lang: "uk", Code: "000000"}); r.code() != "invalid_code" {
		t.Fatalf("a wrong code: %d %s", r.status, r.body)
	}
	e.clk.add(totp.Period)
	r := e.as(l, "POST", "privacy/register", RegisterRequest{Lang: "uk", Code: e.code()})
	if r.status != http.StatusOK || string(r.body) != "# Register (uk)\n" || r.header.Get("Content-Type") != "text/markdown; charset=utf-8" ||
		r.header.Get("Content-Disposition") != `attachment; filename="register-uk.md"` || r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("register: %d %v %s", r.status, r.header, r.body)
	}
	if r := e.as(l, "POST", "privacy/register", RegisterRequest{Lang: "uk", Code: e.code()}); r.code() != "invalid_code" {
		t.Errorf("the same code again: %d %s", r.status, r.body)
	}
	if !slices.Equal(p.exports, []string{"register uk rescue"}) {
		t.Errorf("exports = %v", p.exports)
	}

	var view api.Compliance
	if r := e.as(l, "POST", "privacy/compliance/backup", nil); r.status != http.StatusOK {
		t.Fatalf("mark: %d %s", r.status, r.body)
	}
	if r := e.as(l, "GET", "privacy/compliance", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &view) != nil ||
		len(view.Items) != 2 || view.Items[1].State != privacy.StateDone || view.Items[1].Marked.By != "rescue" {
		t.Fatalf("compliance: %d %s", r.status, r.body)
	}

	got := map[string][]any{}
	for _, rec := range e.ev.all() {
		if action, _ := rec.Data["action"].(string); strings.HasPrefix(action, "breach_") || action == ActionRegisterExport || action == ActionBackupMark {
			got[action] = append(got[action], rec.Data["target"])
		}
		if raw, _ := json.Marshal(rec); strings.Contains(string(raw), secret) {
			t.Errorf("an event carries the content: %s", raw)
		}
	}
	want := map[string][]any{
		ActionBreachCreate: {b.ID}, ActionBreachUpdate: {b.ID}, ActionBreachClose: {b.ID},
		ActionRegisterExport: {"uk"}, ActionBackupMark: {""},
	}
	for k, v := range want {
		if !slices.Equal(got[k], v) {
			t.Errorf("admin_action %s: %v, want %v", k, got[k], v)
		}
	}
}

// fullBreaches answers the journal and the compliance page with every
// field set.
type fullBreaches struct {
	*fakePrivacy
	b    privacy.Breach
	comp api.Compliance
}

func (p *fullBreaches) Breaches(context.Context) (api.Breaches, error) {
	return api.Breaches{Items: []privacy.Breach{p.b}}, nil
}

func (p *fullBreaches) Breach(context.Context, string) (privacy.Breach, error) { return p.b, nil }

func (p *fullBreaches) Compliance(context.Context) (api.Compliance, error) { return p.comp, nil }

// TestWebClient_BreachContract runs the calls of breaches, the register
// and the compliance page of the web client against this server with
// every field set: the client refuses unknown fields.
func TestWebClient_BreachContract(t *testing.T) {
	t.Parallel()
	p := &fullBreaches{fakePrivacy: newFakePrivacy(0)}
	n := 0
	fill(reflect.ValueOf(&p.b).Elem(), &n)
	fill(reflect.ValueOf(&p.comp).Elem(), &n)
	e, _ := pageEnv(t, withPrivacy(p), fromLoopback)
	ctx := context.Background()
	who := core.Caller{Addr: netip.MustParseAddr(browserIP)}
	ac := liveClient(t, e, adminToken)
	login, err := ac.AdminLogin(ctx, who, core.KindEmergency, rescueUser, rescuePass, e.code(), testKey.text)
	if err != nil {
		t.Fatal(err)
	}
	who.Session, who.CSRF = login.Session, login.CSRF
	list, err := ac.AdminBreaches(ctx, who)
	if err != nil || !reflect.DeepEqual(generic(t, list), generic(t, api.Breaches{Items: []privacy.Breach{p.b}})) {
		t.Fatalf("list differs: %v\n got %+v\nwant %+v", err, list, p.b)
	}
	one, err := ac.AdminBreach(ctx, who, p.b.ID)
	if err != nil || !reflect.DeepEqual(generic(t, one), generic(t, p.b)) {
		t.Fatalf("breach differs: %v", err)
	}
	comp, err := ac.AdminCompliance(ctx, who)
	if err != nil || !reflect.DeepEqual(generic(t, comp), generic(t, p.comp)) {
		t.Fatalf("compliance differs: %v\n got %+v\nwant %+v", err, comp, p.comp)
	}
	facts := core.BreachFacts{What: "Lost", Found: time.Date(2026, 12, 13, 10, 30, 0, 0, time.UTC), People: 2,
		Authority: core.NotifyUndecided, Subjects: core.NotifyNot}
	b, err := ac.AdminBreachCreate(ctx, who, facts)
	if err != nil || b.What != "Lost" || b.Subjects != core.NotifyNot {
		t.Fatalf("create: %+v %v", b, err)
	}
	facts.People = 5
	if b, err = ac.AdminBreachUpdate(ctx, who, b.ID, facts); err != nil || b.People != 5 {
		t.Fatalf("update: %+v %v", b, err)
	}
	if b, err = ac.AdminBreachClose(ctx, who, b.ID, "Found"); err != nil || b.Open() {
		t.Fatalf("close: %+v %v", b, err)
	}
	if _, err := ac.AdminBreachClose(ctx, who, b.ID, "Again"); !errors.Is(err, core.ErrBreachClosed) {
		t.Errorf("second close: %v", err)
	}
	e.clk.add(31 * time.Second) // the code of the sign-in is spent
	if md, err := ac.AdminRegister(ctx, who, "en", e.code()); err != nil || string(md) != "# Register (en)\n" {
		t.Errorf("register: %q %v", md, err)
	}
	if _, err := ac.AdminRegister(ctx, who, "en", "000000"); !errors.Is(err, core.ErrCode) {
		t.Errorf("register with a wrong code: %v", err)
	}
	if m, err := ac.AdminMarkBackup(ctx, who); err != nil || m.By != rescueUser {
		t.Errorf("mark: %+v %v", m, err)
	}
}
