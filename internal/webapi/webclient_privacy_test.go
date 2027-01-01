package webapi

import (
	"context"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"aldap/internal/privacy"
	"aldap/internal/web/core"
)

// richPrivacy answers the console with every field of the notice set.
type richPrivacy struct {
	*fakePrivacy
	admin NoticeAdmin
}

func (p *richPrivacy) NoticeAdmin(context.Context) (NoticeAdmin, error) { return p.admin, nil }

// TestWebClient_PrivacyContract runs the calls of the data processing
// notice of the web client against this server: the user page, the link
// flow and the console.
func TestWebClient_PrivacyContract(t *testing.T) {
	t.Parallel()
	p := &richPrivacy{fakePrivacy: newFakePrivacy(1)}
	n := 0
	fill(reflect.ValueOf(&p.admin).Elem(), &n)
	if p.admin.Current == nil || len(p.admin.Versions) != 1 || len(p.admin.Reasons) != 1 || p.admin.Draft.Abroad.UK == "" {
		t.Fatalf("the sample notice has empty fields: %+v", p.admin)
	}
	e, page := pageEnv(t, withPrivacy(p), fromLoopback)
	ctx := context.Background()
	who := core.Caller{Addr: netip.MustParseAddr(browserIP)}
	followCookie(&who)

	// The user page.
	pc := liveClient(t, e, portalToken)
	info, err := pc.PortalInfo(ctx, who)
	if err != nil || info.Notice != 1 {
		t.Fatalf("info: %+v %v", info, err)
	}
	if _, err := pc.PortalNotice(ctx, who, "uk"); !errors.Is(err, core.ErrSession) {
		t.Fatalf("the notice without a session: %v", err)
	}
	l, err := pc.PortalLogin(ctx, who, "uma", umaPass, "", "")
	if err != nil || l.Step != core.StepNotice {
		t.Fatalf("login: %+v %v", l, err)
	}
	signed := who
	signed.Session, signed.CSRF = l.Session, l.CSRF
	v, _ := p.NoticeVersion()
	want := generic(t, Notice{Version: 1, Published: v.Published, Doc: v.Doc("uk")})
	if notice, err := pc.PortalNotice(ctx, signed, "uk"); err != nil || !reflect.DeepEqual(generic(t, notice), want) {
		t.Fatalf("notice: %+v %v", notice, err)
	}
	if _, err := pc.PortalNoticeAck(ctx, signed, 2); !errors.Is(err, core.ErrNoticeChanged) {
		t.Errorf("another version: %v", err)
	}
	if s, err := pc.PortalNoticeAck(ctx, signed, 1); err != nil || s.Step != "" || s.Account != "uma" {
		t.Errorf("ack: %+v %v", s, err)
	}

	page.mu.Lock()
	page.users["k-wendy"].link = linkCode
	page.mu.Unlock()
	if n, err := pc.PortalLinkCheck(ctx, who, "wendy", linkCode); err != nil || n.Notice != 1 || n.Code {
		t.Fatalf("link check: %+v %v", n, err)
	}
	if err := pc.PortalLinkPassword(ctx, who, "wendy", linkCode, newPass, ""); !errors.Is(err, core.ErrNoticeRequired) {
		t.Errorf("password before the notice: %v", err)
	}
	if notice, err := pc.PortalLinkNoticeText(ctx, who, core.LinkPassword, "wendy", linkCode, "uk"); err != nil || !reflect.DeepEqual(generic(t, notice), want) {
		t.Errorf("the notice of a link: %+v %v", notice, err)
	}
	if _, err := pc.PortalLinkNoticeText(ctx, who, core.LinkPassword, "wendy", "ZZZZ-ZZZZ-ZZZZ", "uk"); !errors.Is(err, core.ErrLink) {
		t.Errorf("the notice of a wrong link: %v", err)
	}
	if err := pc.PortalLinkNotice(ctx, who, core.LinkPassword, "wendy", linkCode, 1); err != nil {
		t.Fatalf("link notice: %v", err)
	}
	if n, err := pc.PortalLinkCheck(ctx, who, "wendy", linkCode); err != nil || n.Notice != 0 {
		t.Errorf("link check after the notice: %+v %v", n, err)
	}

	// The console.
	ac := liveClient(t, e, adminToken)
	login, err := ac.AdminLogin(ctx, who, core.KindEmergency, rescueUser, rescuePass, e.code(), testKey.text)
	if err != nil {
		t.Fatal(err)
	}
	if !login.Privacy {
		t.Error("the session does not name the section")
	}
	who.Session, who.CSRF = login.Session, login.CSRF
	got, err := ac.AdminNotice(ctx, who)
	if err != nil || !reflect.DeepEqual(generic(t, got), generic(t, p.admin)) {
		t.Fatalf("notice of the admin panel differs: %v\n got %+v\nwant %+v", err, got, p.admin)
	}
	texts := core.NoticeTexts{Intro: core.NoticeLang{EN: "Intro.", UK: "Вступ."}, Where: core.NoticeLang{UK: "В Україні."}}
	if _, err := ac.AdminNoticeDraft(ctx, who, texts); err != nil {
		t.Fatal(err)
	}
	if got := p.draftOf(); !reflect.DeepEqual(generic(t, got), generic(t, texts)) {
		t.Errorf("the draft the core received: %+v", got)
	}
	e.clk.add(31 * time.Second) // the code of the sign-in is spent
	if v, err := ac.AdminNoticePublish(ctx, who, 2, e.code()); err != nil || v.N != 2 {
		t.Fatalf("publish: %+v %v", v, err)
	}
	e.clk.add(31 * time.Second)
	if _, err := ac.AdminNoticePublish(ctx, who, 2, e.code()); !errors.Is(err, core.ErrNoticeChanged) {
		t.Errorf("second publish: %v", err)
	}
	e.clk.add(31 * time.Second)
	data, err := ac.AdminAcknowledgements(ctx, who, 1, "", e.code())
	if err != nil || !strings.HasPrefix(string(data), "account,version") {
		t.Errorf("export: %q %v", data, err)
	}
	if _, err := ac.AdminAcknowledgements(ctx, who, 1, "", "000000"); !errors.Is(err, core.ErrCode) {
		t.Errorf("export with a wrong code: %v", err)
	}
	list, err := ac.AdminNoticeUnread(ctx, who, 1)
	sample, _ := p.NoticeUnread(ctx, 0, DefaultPerPage)
	sample.Page, sample.PerPage = 1, DefaultPerPage
	if err != nil || !reflect.DeepEqual(generic(t, list), generic(t, sample)) || len(list.Items) != len(unread) {
		t.Errorf("unread: %+v %v", list, err)
	}
	e.clk.add(31 * time.Second)
	if data, err := ac.AdminNoticeUnreadCSV(ctx, who, e.code()); err != nil || !strings.HasPrefix(string(data), "account,name") {
		t.Errorf("export of the unread: %q %v", data, err)
	}
	if _, err := ac.AdminNoticeUnreadCSV(ctx, who, "000000"); !errors.Is(err, core.ErrCode) {
		t.Errorf("export of the unread with a wrong code: %v", err)
	}
	if now, err := ac.AdminNoticeCurrent(ctx, who, "uk"); err != nil || now.Version != 2 || now.Doc.Lang != "uk" {
		t.Errorf("the version to print: %+v %v", now, err)
	}
	if data, err := ac.AdminNoticeFile(ctx, who, "uk"); err != nil || !strings.Contains(string(data), `<html lang="uk">`) {
		t.Errorf("the file: %q %v", data, err)
	}
	p.mu.Lock()
	p.missing = []string{privacy.MissingAddress}
	p.mu.Unlock()
	e.clk.add(31 * time.Second)
	if _, err := ac.AdminNoticePublish(ctx, who, 3, e.code()); !errors.Is(err, core.ErrNoticeIncomplete) {
		t.Errorf("publish without the address: %v", err)
	}
}

// draftOf returns the texts the fake received.
func (f *fakePrivacy) draftOf() privacy.Texts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.draft
}
