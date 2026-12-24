package core

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

// StepNotice is the step of a session that waits until the person reads the data
// processing notice; only the notice and the sign-out are open.
const StepNotice = "notice"

// Sentinel errors of the personal data calls.
var (
	// ErrNoticeRequired: the password link waits until the person reads
	// the notice.
	ErrNoticeRequired = errors.New("core: the notice is not read")
	// ErrNoticeChanged: another version of the notice was published
	// meanwhile; the page shows the new one.
	ErrNoticeChanged = errors.New("core: the notice changed")
	// ErrUnchanged: the notice matches the version in force; there is
	// nothing to publish.
	ErrUnchanged = errors.New("core: nothing changed")
	// ErrControllerRequired: the notice names no controller; the settings
	// must name one before it is published.
	ErrControllerRequired = errors.New("core: no controller is named")
)

// NoticeRun is a piece of text of the notice; Code marks a name of a
// field shown as code.
type NoticeRun struct {
	Text string `json:"text"`
	Code bool   `json:"code,omitempty"`
}

// NoticeBlock is a paragraph or a list of the notice.
type NoticeBlock struct {
	Para []NoticeRun   `json:"para,omitempty"`
	List [][]NoticeRun `json:"list,omitempty"`
}

// NoticeSection is a titled part of the notice.
type NoticeSection struct {
	ID      string        `json:"id"`
	Heading string        `json:"heading"`
	Blocks  []NoticeBlock `json:"blocks"`
}

// NoticeDoc is the notice in one language.
type NoticeDoc struct {
	Lang     string          `json:"lang"`
	Intro    []NoticeBlock   `json:"intro,omitempty"`
	Sections []NoticeSection `json:"sections"`
}

// Notice is a version of the notice in one language.
type Notice struct {
	Version   int       `json:"version"`
	Published time.Time `json:"published"`
	Doc       NoticeDoc `json:"doc"`
}

// NoticeLang is a text in every language of the page.
type NoticeLang struct {
	EN string `json:"en"`
	UK string `json:"uk"`
}

// NoticeTexts are the texts the administrator writes.
type NoticeTexts struct {
	Intro  NoticeLang `json:"intro"`
	Where  NoticeLang `json:"where"`
	Abroad NoticeLang `json:"abroad"`
}

// NoticeVersion describes a published version.
type NoticeVersion struct {
	N         int       `json:"n"`
	Published time.Time `json:"published"`
	By        string    `json:"by"`
}

// Reasons why the version in force no longer matches.
const (
	ReasonController = "controller"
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
	ReasonApprovals  = "approvals"
	ReasonText       = "text"
)

// NoticeReasons lists every reason, in the order the page shows them.
var NoticeReasons = []string{ReasonController, ReasonContact, ReasonFields, ReasonSource, ReasonRecipients,
	ReasonGrace, ReasonAnonymise, ReasonChanges, ReasonBackups, ReasonBrowsers, ReasonValues, ReasonApprovals, ReasonText}

// NoticeAdmin is what the console shows of the notice.
type NoticeAdmin struct {
	// Draft holds the texts being edited.
	Draft NoticeTexts `json:"draft"`
	// Current is the version in force; nil before the first one.
	Current *NoticeVersion `json:"current,omitempty"`
	// Next is the number the next version gets.
	Next int `json:"next"`
	// Stale tells that the version in force no longer matches; Reasons
	// say why.
	Stale   bool     `json:"stale"`
	Reasons []string `json:"reasons,omitempty"`
	// NoController tells that the notice would name no controller: it is
	// not published until the settings name one.
	NoController bool `json:"no_controller,omitempty"`
	// Fixed tells that the configuration does not let the console change
	// the texts: the next version has the default ones. Saved holds the
	// texts saved earlier, which do not apply (SPEC §32.11).
	Fixed bool         `json:"fixed,omitempty"`
	Saved *NoticeTexts `json:"saved,omitempty"`
	// Read counts the people who acknowledged the version in force;
	// People those who can read it, -1 when unknown.
	Read   int `json:"read"`
	People int `json:"people"`
	// Preview is the next version, keyed by language.
	Preview map[string]NoticeDoc `json:"preview"`
	// Versions lists the published versions, the newest first.
	Versions []NoticeVersion `json:"versions"`
	// URL is the address of the notice without sign-in; empty when the
	// address of the user page is not set.
	URL string `json:"url,omitempty"`
}

// PrivacyTerms are the settings of personal data in force.
type PrivacyTerms struct {
	ControllerName string         `json:"controller_name"`
	Contact        string         `json:"contact"`
	Days           map[string]int `json:"days"`
}

// PrivacyOverride holds the settings of personal data kept in the
// storage; a nil or missing value follows the configuration.
type PrivacyOverride struct {
	ControllerName *string        `json:"controller_name,omitempty"`
	Contact        *string        `json:"contact,omitempty"`
	Days           map[string]int `json:"days,omitempty"`
}

// PrivacyRange is the allowed range of a number of the settings.
type PrivacyRange struct {
	Key string `json:"key"`
	Min int    `json:"min"`
	Max int    `json:"max"`
}

// PrivacySettings are the settings of personal data with where each value
// comes from.
type PrivacySettings struct {
	Configured PrivacyTerms    `json:"configured"`
	Stored     PrivacyOverride `json:"stored"`
	Effective  PrivacyTerms    `json:"effective"`
	Ranges     []PrivacyRange  `json:"ranges"`
}

// Bounds of the texts of personal data, in characters.
const (
	ControllerNameMaxLen = 128
	PrivacyContactMaxLen = 256
	// NoticeTextMaxLen bounds each text of the administrator in the
	// notice.
	NoticeTextMaxLen = 4000
)

// PortalNotice returns the version of the notice in force in lang;
// ErrNotFound before the first one. It needs no session.
func (c *Client) PortalNotice(ctx context.Context, who Caller, lang string) (Notice, error) {
	var out Notice
	return out, c.do(ctx, who, http.MethodGet, portalPrefix+"notice"+query(url.Values{"lang": {lang}}), nil, &out)
}

// PortalNoticeAck records that the person of the session read version n.
// ErrNoticeChanged: another version is in force by now.
func (c *Client) PortalNoticeAck(ctx context.Context, who Caller, version int) (PortalSession, error) {
	in := struct {
		Version int `json:"version"`
	}{version}
	var out PortalSession
	return out, c.do(ctx, who, http.MethodPost, portalPrefix+"notice", in, &out)
}

// PortalLinkNotice records, on the way of a link of purpose
// (LinkPassword, LinkTOTP), that the person read version n. ErrLink for a
// wrong pair; the link stays valid.
func (c *Client) PortalLinkNotice(ctx context.Context, who Caller, purpose, username, link string, version int) error {
	in := struct {
		Username string `json:"username"`
		Link     string `json:"link"`
		Version  int    `json:"version"`
		Purpose  string `json:"purpose"`
	}{username, link, version, purpose}
	return c.do(ctx, who, http.MethodPost, portalPrefix+"link/notice", in, nil)
}

// AdminNotice returns the state of the notice.
func (c *Client) AdminNotice(ctx context.Context, who Caller) (NoticeAdmin, error) {
	var out NoticeAdmin
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"privacy/notice", nil, &out)
}

// AdminNoticeDraft saves the texts being edited and returns the new
// state. ErrInvalid: a text is too long or holds control characters.
func (c *Client) AdminNoticeDraft(ctx context.Context, who Caller, texts NoticeTexts) (NoticeAdmin, error) {
	var out NoticeAdmin
	return out, c.do(ctx, who, http.MethodPut, adminPrefix+"privacy/notice", texts, &out)
}

// AdminNoticePublish publishes the draft as version n, the number the
// page showed; it needs a 2FA code every time. ErrNoticeChanged: n is
// used by now; ErrUnchanged: there is nothing new to publish.
func (c *Client) AdminNoticePublish(ctx context.Context, who Caller, version int, code string) (NoticeVersion, error) {
	in := struct {
		Version int    `json:"version"`
		Code    string `json:"code"`
	}{version, code}
	var out NoticeVersion
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"privacy/notice/publish", in, &out)
}

// AdminAcknowledgements exports as CSV who read version n, or which
// versions the person named account read; exactly one of them is set.
// It needs a 2FA code every time.
func (c *Client) AdminAcknowledgements(ctx context.Context, who Caller, version int, account, code string) ([]byte, error) {
	in := struct {
		Version int    `json:"version,omitempty"`
		Account string `json:"account,omitempty"`
		Code    string `json:"code"`
	}{version, account, code}
	var out []byte
	return out, c.sendJSON(ctx, c.hc, who, http.MethodPost, adminPrefix+"privacy/acknowledgements", in, &out)
}

// NoticeFileName is the name of an export of acknowledgements.
func NoticeFileName(version int, account string) string {
	if account != "" {
		return "acknowledgements-" + safeName(account) + ".csv"
	}
	return "acknowledgements-v" + strconv.Itoa(version) + ".csv"
}

// safeName keeps the letters, digits and -_. of a name for a file name.
func safeName(s string) string {
	b := []byte(s)
	for i, ch := range b {
		ok := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '-' || ch == '_' || ch == '.'
		if !ok {
			b[i] = '_'
		}
	}
	return string(b)
}
