package portal

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// linkPage is the data of the first step of a link of the page: the user
// name and the code of the link.
type linkPage struct {
	*page
	Username string
	Code     string
}

// ruleView is one rule of the password policy on the «New password» page.
type ruleView struct {
	// Name is the name of the rule in the policy; the script looks it up.
	Name string
	Text string
	// Detail is shown under the text in a monospace font: the list of
	// symbols.
	Detail string
	// Limit is the number of the rule (the least length).
	Limit int
	// Found are the words of the organization found in the refused
	// password.
	Found string
	// State is "" before a password was sent, "ok" or "bad" after the
	// core refused one; StateText says the same in words.
	State     string
	StateText string
}

// newPage is the data of the «New password» page. It serves the second
// step of a password link and the first own password after a sign-in with
// the current work password.
type newPage struct {
	*page
	// Action is where the form goes.
	Action string
	// Link is true for the page of a password link: the form carries the
	// user name and the code, and the page is «Step 2 of 2».
	Link     bool
	Username string
	Code     string
	// OwnWords are the words of the person a link form carries on.
	OwnWords string
	Rules    []ruleView
	// Notes are the rules the browser cannot check, as plain lines.
	Notes []string
	// Kind, Words and Length are the starting values of the generator;
	// Min and Max are the bounds of the length of a password.
	Kind   string
	Words  int
	Length int
	Min    int
	Max    int
	// Symbols are the characters that count as a symbol, WordList the
	// words of the generator and Denied the words of the organization a
	// password must not contain, for the script.
	Symbols  string
	WordList string
	Denied   string
	// TOTP is true on the page of a change of the password when the
	// account has an authenticator application: the form asks for a code.
	TOTP bool
	// Why is set on the page of a password that must be changed and says
	// why: its age ended, an administrator asked for a change, it was
	// found in the list of breached passwords or it does not meet the
	// password rules.
	Why string
	// Create marks the page of the first own password of a person who
	// signs in with the password of the directory: it says what changes.
	Create bool
	// Confirm asks for the password the person signed in with: it
	// confirms the first own password, which must differ from it.
	Confirm bool
	// view is the template of the page: the new password or its change.
	view string
}

func (h *Handler) newLinkPage(w http.ResponseWriter, r *http.Request) linkPage {
	p := linkPage{page: h.start(w, r, "portal.link.title")}
	p.Back = pathLink
	if !p.ready {
		p.Error = p.T("portal.down")
	}
	return p
}

func (h *Handler) linkPage(w http.ResponseWriter, r *http.Request) {
	h.render.Render(w, http.StatusOK, "link", h.newLinkPage(w, r))
}

// linkForm reads the name and the code of a password link from a form
// and checks the form token. ok is false when the answer is written.
func (h *Handler) linkForm(w http.ResponseWriter, r *http.Request) (linkPage, bool) {
	return h.pairForm(w, r, "link", h.newLinkPage)
}

// pairForm is linkForm for the link whose first page is view.
func (h *Handler) pairForm(w http.ResponseWriter, r *http.Request, view string, start func(http.ResponseWriter, *http.Request) linkPage) (p linkPage, ok bool) {
	if !h.form(w, r) {
		return p, false
	}
	p = start(w, r)
	p.Username, p.Code = field(r, "username", maxName), field(r, "code", maxLinkCode)
	switch {
	case !p.ready:
		h.render.Render(w, http.StatusServiceUnavailable, view, p)
	case !h.cookies.CheckFormToken(r, r.PostForm.Get("csrf")):
		p.Error = p.T("error.form")
		h.render.Render(w, http.StatusForbidden, view, p)
	case p.Username == "" || p.Code == "":
		p.Error = p.T("portal.link.invalid")
		h.render.Render(w, http.StatusUnauthorized, view, p)
	default:
		return p, true
	}
	return p, false
}

// linkRefused answers a refusal of a link step. Every wrong pair reads
// the same: the page does not tell whether the account exists (SPEC
// §22.2).
func (h *Handler) linkRefused(w http.ResponseWriter, p linkPage, err error, textKey string) {
	h.pairRefused(w, "link", p, err, textKey)
}

// pairRefused is linkRefused for the link whose first page is view.
func (h *Handler) pairRefused(w http.ResponseWriter, view string, p linkPage, err error, textKey string) {
	switch {
	case errors.Is(err, core.ErrLink), errors.Is(err, core.ErrInvalid):
		p.Error = p.T(textKey)
		h.render.Render(w, http.StatusUnauthorized, view, p)
	case errors.Is(err, core.ErrBusy):
		p.Error = p.T("signin.busy")
		h.render.Render(w, http.StatusServiceUnavailable, view, p)
	default:
		h.quiet.Warn("link not checked", "err", err)
		p.Error = p.T("portal.down")
		h.render.Render(w, http.StatusServiceUnavailable, view, p)
	}
}

// linkCheck is the first step: a right pair of name and code opens the
// «New password» page, whose form carries the pair on.
func (h *Handler) linkCheck(w http.ResponseWriter, r *http.Request) {
	p, ok := h.linkForm(w, r)
	if !ok {
		return
	}
	h.openNew(w, r, p)
}

// openNew checks the pair of a link and opens the «New password» page,
// or the notice the person reads before it.
func (h *Handler) openNew(w http.ResponseWriter, r *http.Request, p linkPage) {
	link, err := h.core.PortalLinkCheck(r.Context(), h.anonymous(r), p.Username, p.Code)
	if err != nil {
		h.linkRefused(w, p, err, "portal.link.invalid")
		return
	}
	if link.Notice > 0 {
		h.linkNotice(w, r, p)
		return
	}
	np := h.buildNew(p.page, pathLinkNew, p.Username, p.Code, link.Words)
	np.TOTP = link.Code
	h.render.Render(w, http.StatusOK, "new", np)
}

// linkPassword is the second step: the new password with the pair of the
// first step.
func (h *Handler) linkPassword(w http.ResponseWriter, r *http.Request) {
	p, ok := h.linkForm(w, r)
	if !ok {
		return
	}
	// Whether a code is asked and which words the script looks for only
	// shape the page again after a refusal; the core checks both itself
	// (SPEC §32.1, §42.13).
	np := h.buildNew(p.page, pathLinkNew, p.Username, p.Code, strings.Fields(field(r, "own_words", maxOwnWords)))
	np.TOTP = r.PostForm.Get("with_code") == "1"
	password, ok := h.typedPassword(w, r, &np)
	if !ok {
		return
	}
	err := h.core.PortalLinkPassword(r.Context(), h.anonymous(r), p.Username, p.Code, password, field(r, "otp", codeDigits))
	switch {
	case err == nil:
		// Every session of the account ended in the core; the browser
		// forgets its own.
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=saved")
	case errors.Is(err, core.ErrPolicy):
		h.policyRefused(w, &np, err)
	case errors.Is(err, core.ErrCode):
		np.TOTP = true
		np.Error = np.T("portal.code.invalid")
		h.render.Render(w, http.StatusUnauthorized, "new", np)
	case errors.Is(err, core.ErrNoticeRequired):
		// A version of the notice was published between the steps.
		h.linkNotice(w, r, p)
	default:
		// The link was used up or expired between the two steps: a second
		// click on «Save the password» lands here too.
		h.linkRefused(w, p, err, "portal.link.used")
	}
}

// maxOwnWords bounds the words of the person a link form carries on.
const maxOwnWords = 1024

// buildNew builds the «New password» page from the policy in force; own
// are the words of the person the password must not contain.
func (h *Handler) buildNew(base *page, action, username, code string, own []string) newPage {
	p := newPage{page: base, Action: action, Link: action == pathLinkNew, Username: username, Code: code, view: "new"}
	p.Back = pathSignIn
	if p.Link {
		p.Back = pathLink
	}
	p.setTitle(p.T("portal.new.title"))
	pol := p.info.Policy
	todo := p.T("portal.new.state.todo")
	add := func(on bool, name, text, detail string, limit int) {
		if on {
			p.Rules = append(p.Rules, ruleView{Name: name, Text: text, Detail: detail, Limit: limit, StateText: todo})
		}
	}
	add(true, core.RuleMinLength, p.N("portal.new.rule.min_length", pol.MinLength), "", pol.MinLength)
	add(pol.RequireUpper, core.RuleUpper, p.T("portal.new.rule.upper"), "", 0)
	add(pol.RequireLower, core.RuleLower, p.T("portal.new.rule.lower"), "", 0)
	add(pol.RequireDigit, core.RuleDigit, p.T("portal.new.rule.digit"), "", 0)
	add(pol.RequireSymbol, core.RuleSymbol, p.T("portal.new.rule.symbol"), spaced(p.info.Symbols), 0)
	add(pol.ASCIIOnly, core.RuleASCII, p.T("portal.new.rule.ascii"), "", 0)
	p.OwnWords, p.Denied = strings.Join(own, " "), strings.Join(slices.Concat(p.info.Words, own), " ")
	orgWords := "portal.new.rule.org_words"
	if !pol.DenyOrgWords {
		orgWords = "portal.new.rule.deny_words"
	}
	add(p.Denied != "", core.RuleOrgWords, p.T(orgWords), "", 0)
	if p.info.BreachedCheck {
		p.Notes = append(p.Notes, p.T("portal.new.note.breached"))
	}
	if pol.DenyUsername {
		p.Notes = append(p.Notes, p.T("portal.new.note.username"))
	}
	p.Notes = append(p.Notes, p.T("portal.new.note.separator"))
	if pol.History > 0 {
		p.Notes = append(p.Notes, p.N("portal.new.note.history", pol.History))
	}
	g := p.info.Generator
	p.Kind, p.Words, p.Length = g.Kind, g.Words, g.Length
	p.Min, p.Max, p.Symbols, p.WordList = pol.MinLength, pol.MaxLength, p.info.Symbols, wordList
	if p.Kind != core.GeneratorChars {
		p.Kind = core.GeneratorWords
	}
	return p
}

// spaced writes the characters of s with a space between them.
func spaced(s string) string {
	out := make([]rune, 0, 2*len(s))
	for i, r := range s {
		if i > 0 {
			out = append(out, ' ')
		}
		out = append(out, r)
	}
	return string(out)
}

// typedPassword reads the new password and its repeat. It writes the
// page again and returns false when they are missing or differ. The
// password is never written back into a page.
func (h *Handler) typedPassword(w http.ResponseWriter, r *http.Request, p *newPage) (string, bool) {
	password, ok := p.typed(r)
	if !ok {
		h.render.Render(w, http.StatusUnprocessableEntity, p.view, *p)
	}
	return password, ok
}

// typed reads the new password and its repeat; false, with the message
// of the page set, when they are missing or differ.
func (p *newPage) typed(r *http.Request) (string, bool) {
	password, repeat := r.PostForm.Get("new-password"), r.PostForm.Get("repeat-password")
	switch {
	case password == "" || repeat == "":
		p.Error = p.T("portal.new.error.empty")
	case password != repeat:
		p.Error = p.T("portal.new.error.mismatch")
	case len(password) > maxPassword:
		p.Error = p.N("portal.new.error.max_length", p.info.Policy.MaxLength)
	default:
		return password, true
	}
	return "", false
}

// refusalKeys are the messages for the rules the page does not list as
// items.
var refusalKeys = map[string]string{
	core.RuleEncoding: "portal.new.error.encoding", core.RuleUsername: "portal.new.error.username", core.RuleSeparator: "portal.new.error.separator",
	core.RuleBreached: "portal.new.error.breached", core.RuleHistory: "portal.new.error.history",
	core.RuleMainPassword: "portal.apps.own.error_main", core.RuleDirectoryPassword: "portal.new.error.work",
	core.RuleAppPassword: "portal.new.error.app", core.RuleOtherPassword: "portal.new.error.console",
}

// policyRefused shows the «New password» page again after the core
// refused the password: the rules it broke are marked, and the message
// names what the list does not show.
func (h *Handler) policyRefused(w http.ResponseWriter, p *newPage, err error) {
	p.refusedBy(err)
	h.render.Render(w, http.StatusUnprocessableEntity, p.view, *p)
}

// refusedBy marks the rules a refusal of the core names and sets the
// message of the page.
func (p *newPage) refusedBy(err error) {
	var ce *core.Error
	broken := map[string]bool{}
	words := ""
	if errors.As(err, &ce) {
		for _, name := range ce.Rules {
			broken[name] = true
		}
		words = strings.Join(ce.Words, ", ")
	}
	listed, others := false, false
	for i := range p.Rules {
		rule := &p.Rules[i]
		if broken[rule.Name] {
			rule.State, rule.StateText, listed = "bad", p.T("portal.new.state.bad"), true
			if rule.Name == core.RuleOrgWords {
				rule.Found = words
			} else {
				others = true
			}
		} else {
			rule.State, rule.StateText = "ok", p.T("portal.new.state.ok")
		}
	}
	switch {
	case broken[core.RuleOrgWords] && !others:
		p.Error = p.T("portal.new.error.org_words", "words", words)
	case listed:
		p.Error = p.T("portal.new.error.rules")
	case broken[core.RuleMaxLength]:
		p.Error = p.N("portal.new.error.max_length", p.info.Policy.MaxLength)
	default:
		p.Error = p.T("portal.new.error.refused")
		for _, name := range []string{core.RuleEncoding, core.RuleUsername, core.RuleSeparator, core.RuleBreached, core.RuleHistory, core.RuleMainPassword,
			core.RuleDirectoryPassword, core.RuleAppPassword, core.RuleOtherPassword} {
			if broken[name] {
				p.Error = p.T(refusalKeys[name])
				break
			}
		}
	}
}

// newPasswordPage is the «New password» page of an account that signed
// in with its current work password during the transition period, or
// with a password that must be changed (SPEC §26.3): until the new
// password is set the session opens nothing else (SPEC §22.2).
func (h *Handler) newPasswordPage(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.session(w, r, core.StepSetPassword)
	if !ok {
		return
	}
	p, ok := h.firstPassword(w, r, who, sess)
	if !ok {
		return
	}
	h.render.Render(w, http.StatusOK, "new", p)
}

// firstPassword builds the page of the first own password; without the
// password rules of the core there is nothing to show.
func (h *Handler) firstPassword(w http.ResponseWriter, r *http.Request, who core.Caller, sess core.PortalSession) (newPage, bool) {
	base := h.start(w, r, "portal.new.title")
	if !base.ready {
		h.Fail(w, r, http.StatusServiceUnavailable)
		return newPage{}, false
	}
	base.CSRF, base.Trusted = who.CSRF, sess.Trusted
	p := h.buildNew(base, pathNew, sess.Account, "", sess.Words)
	if sess.Required {
		p.Why = p.T(requiredKey(sess))
	} else {
		p.Create, p.Confirm = true, true
		p.Notes = append(p.Notes, p.T("portal.new.note.work"))
	}
	return p, true
}

// requiredKeys say why a password must be changed, by the cause the core
// gives.
var requiredKeys = map[string]string{
	core.CauseExpired: "portal.new.expired", core.CauseAdmin: "portal.new.required_admin", core.CauseBreached: "portal.new.required_breached",
	core.CauseSeparator: "portal.new.required_separator",
}

// requiredKey is the text of why a password must be changed; without a
// known cause, a password whose age ended or one that does not meet the
// password rules.
func requiredKey(sess core.PortalSession) string {
	if key, ok := requiredKeys[sess.Cause]; ok {
		return key
	}
	if sess.Expired {
		return "portal.new.expired"
	}
	return "portal.new.required"
}

func (h *Handler) newPassword(w http.ResponseWriter, r *http.Request) {
	who, sess, ok := h.sessionForm(w, r, core.StepSetPassword)
	if !ok {
		return
	}
	p, ok := h.firstPassword(w, r, who, sess)
	if !ok {
		return
	}
	password, ok := h.typedPassword(w, r, &p)
	if !ok {
		return
	}
	current := ""
	if p.Confirm {
		if current = r.PostForm.Get("current"); current == "" || len(current) > maxPassword {
			p.Error = p.T("portal.change.failed.password")
			h.render.Render(w, http.StatusUnauthorized, "new", p)
			return
		}
	}
	err := h.core.PortalSetPassword(r.Context(), who, current, password)
	switch {
	case err == nil:
		// The session ended with the step: the person signs in again with
		// the new password.
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=saved")
	case errors.Is(err, core.ErrPolicy):
		h.policyRefused(w, &p, err)
	case errors.Is(err, core.ErrCredentials):
		p.Error = p.T("portal.change.failed.password")
		h.render.Render(w, http.StatusUnauthorized, "new", p)
	case errors.Is(err, core.ErrAddress):
		h.moved(w)
	default:
		h.refused(w, r, err)
	}
}

// moved answers a step the core takes only from the address of the sign-in:
// the browser moved to another network, and the person signs in there.
func (h *Handler) moved(w http.ResponseWriter) {
	h.cookies.ClearSession(w)
	web.Redirect(w, pathSignIn+"?notice=ended")
}

// changeOf builds the page of a change of the password for a signed-in
// account, or of the first own password where the page offers one. ok is
// false when the answer is written.
func (h *Handler) changeOf(w http.ResponseWriter, r *http.Request, who core.Caller) (newPage, bool) {
	acc, err := h.core.PortalAccount(r.Context(), who)
	if err != nil {
		h.refused(w, r, err)
		return newPage{}, false
	}
	if acc.DirectoryPassword && !acc.CreatePassword {
		h.Fail(w, r, http.StatusNotFound)
		return newPage{}, false
	}
	title := "portal.change.title"
	if acc.DirectoryPassword {
		title = "portal.create.title"
	}
	base := h.start(w, r, title)
	if !base.ready {
		h.Fail(w, r, http.StatusServiceUnavailable)
		return newPage{}, false
	}
	base.CSRF = who.CSRF
	p := h.buildNew(base, pathChange, acc.Account, "", acc.Words)
	p.setTitle(p.T(title))
	p.Back, p.TOTP, p.view = pathChange, acc.TOTP, "change"
	if p.Create = acc.DirectoryPassword; p.Create {
		p.Notes = append(p.Notes, p.T("portal.new.note.work"))
	}
	return p, true
}

// changePage is the page where a signed-in person changes the own
// password (SPEC §22.1).
func (h *Handler) changePage(w http.ResponseWriter, r *http.Request) {
	// Without a session the sign-in comes first and leads back here; the
	// name a link carries after # stays with the address (SPEC §31.10).
	if h.caller(r).Session == "" {
		web.Redirect(w, pathSignIn+"?"+keyNext+"="+nextPassword)
		return
	}
	who, sess, ok := h.session(w, r, "")
	if !ok {
		return
	}
	if p, ok := h.changeOf(w, r, who); ok {
		p.Trusted = sess.Trusted
		h.render.Render(w, http.StatusOK, "change", p)
	}
}

// change sends the current password, the 2FA code of an account that has
// an authenticator application and the new password to the core. A wrong
// current password and a wrong code read the same; the core looks at the
// new password only when both are right.
func (h *Handler) change(w http.ResponseWriter, r *http.Request) {
	who, _, ok := h.sessionForm(w, r, "")
	if !ok {
		return
	}
	p, ok := h.changeOf(w, r, who)
	if !ok {
		return
	}
	password, ok := h.typedPassword(w, r, &p)
	if !ok {
		return
	}
	failed := "portal.change.failed.password"
	if p.TOTP {
		failed = "portal.change.failed.code"
	}
	current, otp := r.PostForm.Get("current"), otpField(r)
	if current == "" || len(current) > maxPassword || (p.TOTP && otp == "") {
		p.Error = p.T(failed)
		h.render.Render(w, http.StatusUnauthorized, "change", p)
		return
	}
	err := h.core.PortalChangePassword(r.Context(), who, current, otp, password)
	switch {
	case err == nil:
		// Every session of the account ended in the core: the person signs
		// in again with the new password.
		h.cookies.ClearSession(w)
		web.Redirect(w, pathSignIn+"?notice=saved")
	case errors.Is(err, core.ErrPolicy):
		h.policyRefused(w, &p, err)
	case errors.Is(err, core.ErrCredentials), errors.Is(err, core.ErrCode), errors.Is(err, core.ErrInvalid):
		p.Error = p.T(failed)
		h.render.Render(w, http.StatusUnauthorized, "change", p)
	default:
		h.refused(w, r, err)
	}
}
