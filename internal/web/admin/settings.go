package admin

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Kinds of a field of the settings form.
const (
	fieldNumber = "number"
	fieldCheck  = "check"
	fieldText   = "text"
	fieldArea   = "area"
	fieldURL    = "url"
	fieldChoice = "choice"
	// fieldFixed shows the value without a field: the configuration file
	// sets it.
	fieldFixed = "fixed"
)

// fieldOrder marks a longest password that is shorter than the shortest.
const fieldOrder = "max_length_order"

// The term of the changes of settings, the one it is bounded by, and the
// mark of a term that is longer.
const (
	fieldValuesDays    = "change_values_days"
	fieldAnonymiseDays = "anonymise_after_days"
	fieldValuesOrder   = "change_values_order"
)

// Names of the texts of personal data in the settings form.
const (
	fieldController        = "controller_name"
	fieldControllerAddress = "controller_address"
	fieldContact           = "privacy_contact"
)

// privacyNumbers are the numbers of personal data in the order of the
// page: the key the core names them by (the field of the form), the prefix
// of their texts and their unit. A key the core does not send has no
// field.
var privacyNumbers = []struct{ key, prefix string }{
	{"grace_days", "settings.privacy.grace."}, {fieldAnonymiseDays, "settings.privacy.anonymise."},
	{"copy_available_days", "settings.privacy.copy."}, {"postpone_max_days", "settings.privacy.postpone."},
	{"mass_guard", "settings.privacy.mass_guard."}, {"breach_log_days", "settings.privacy.breach."},
	{"change_notice_days", "settings.privacy.changes."}, {"signin_history_days", "settings.privacy.signin_history."},
	{fieldValuesDays, "settings.privacy.change_values."},
}

// privacyAccounts is the number of personal data counted in accounts; the
// others are days.
const privacyAccounts = "mass_guard"

// optionView is one choice of a field.
type optionView struct {
	Value   string
	Label   string
	Checked bool
	// Sample shows the choice next to its name: sampleStyle, sampleColor
	// or sampleBackground, drawn with Style, Color and Background; "" =
	// none.
	Sample     string
	Style      string
	Color      string
	Background string
}

// Kinds of the sample of a choice.
const (
	sampleStyle      = "style"
	sampleColor      = "color"
	sampleBackground = "background"
)

// settingView is one value of the settings page.
type settingView struct {
	Label string
	// Value is the value in force as a text (the page without a form).
	Value string
	Hint  string
	// Warning says why the value is weaker than recommended.
	Warning string

	// Name, Kind and the rest describe the field of the form.
	Name    string
	Kind    string
	Input   string
	Checked bool
	Min     int
	Max     int
	Unit    string
	Options []optionView
	// Mono shows the value of a text field in a monospace font.
	Mono bool
	// Error says what value the field takes, when it was refused.
	Error string
	// Saved is a value saved in the console that does not apply.
	Saved string
	// Lines shows a value of several lines, one item per line.
	Lines bool
	// Origin says where the value in force comes from (SPEC §33.10).
	Origin string
	// Confirm is the label of the confirmation of Names, the user names
	// found in the text; empty without them.
	Confirm string
	Names   []string
}

// settingsPage is the data of the settings page (SPEC §21.3).
type settingsPage struct {
	*panelPage
	Policy    []settingView
	Links     []settingView
	Generator []settingView
	Page      []settingView
	// Privacy holds the settings of personal data; empty without the
	// section.
	Privacy []settingView
	// Breached warns that new passwords are not compared with the list
	// of leaked ones.
	Breached string
	// Form is true for an administrator who may change at least one value.
	Form bool
	// NT is the state of the NT hashes; nil without own passwords.
	NT *ntView
	// Lists is the state of the lists of breached passwords by link; nil
	// without them.
	Lists *breachedView
	// editable names the groups with a value the console may change and
	// closed the keys it may not, with what gives each its value.
	editable map[string]bool
	closed   map[string]string
	// names are the user names found in the own hint under the user name:
	// saving it needs a confirmation (SPEC §40.5).
	names []string
}

// Editable reports a group of values the administrator may change here.
func (p settingsPage) Editable(group string) bool { return p.Admin() && p.editable[group] }

// ReadOnly reports a group an administrator sees but the console changes
// nothing in.
func (p settingsPage) ReadOnly(group string) bool { return p.Admin() && !p.editable[group] }

// ntView is the state of the NT hashes, set in the configuration file.
type ntView struct {
	Enabled  bool
	Group    string
	Accounts string
}

// partView is one group of values for the template.
type partView struct {
	Form  bool
	Items []settingView
}

// Part joins a group of values with the way the page shows them.
func (p settingsPage) Part(group string, items []settingView) partView {
	return partView{Form: p.Editable(group), Items: items}
}

// settingsForm holds the values of the settings form.
type settingsForm struct {
	minLength, maxLength, history         string
	upper, lower, digit, symbol, ascii    bool
	denyUsername                          bool
	linkMinutes                           string
	generatorKind, generatorWords, genLen string
	orgName, support, terms               string
	subtitleUK, subtitleEN                string
	// pagePassword is which password opens the user page.
	pagePassword string
	// pageStyle, pageColor and pageBackground are the look of the user
	// page.
	pageStyle, pageColor, pageBackground string
	// passwordName is what people call the password of the directory and
	// usernameHint the hint under the user name with its own text.
	passwordName, usernameHint     string
	usernameHintUK, usernameHintEN string
	// pageInstall offers to install the user page as an application.
	pageInstall bool
	// controller, address and contact say who processes the data.
	controller, address, contact string
	// days holds the numbers of personal data by their key.
	days map[string]string
	// The lists of breached passwords by link: the field of links as it
	// was typed, the hours between downloads and the entries taken of
	// each list.
	breachedLinks, breachedHours, breachedMax string
	// The words of the organization: the rule and the words of the
	// administrator as they were typed, one per line.
	denyOrgWords bool
	denyWords    string
	// The age of passwords in days: the main password, the console
	// password and the warning before the end.
	maxAge, consoleMaxAge, expireWarning string
	// The lock for inactivity in days: the account, the access to an
	// application and the warning before the lock.
	inactiveAccount, inactiveApp, inactiveWarning string
	// onSignIn is what a sign-in with a breached password does.
	onSignIn string
}

// formOf fills the form with the values in force.
func formOf(s core.Settings) settingsForm {
	f := settingsForm{linkMinutes: strconv.FormatInt(s.Link.EffectiveS/60, 10)}
	if pol := s.Policy; pol != nil {
		e := pol.Effective
		f.minLength, f.maxLength, f.history = strconv.Itoa(e.MinLength), strconv.Itoa(e.MaxLength), strconv.Itoa(e.History)
		f.upper, f.lower, f.digit, f.symbol, f.ascii, f.denyUsername = e.RequireUpper, e.RequireLower, e.RequireDigit, e.RequireSymbol, e.ASCIIOnly, e.DenyUsername
		if b := pol.Breached; breachedOn(pol) {
			f.breachedLinks, f.breachedHours, f.breachedMax = strings.Join(b.URLs, "\n"), hoursOf(b.RefreshS), strconv.Itoa(b.MaxEntries)
		}
		if wordsOn(pol) {
			f.denyOrgWords, f.denyWords = e.DenyOrgWords, strings.Join(e.DenyWords, "\n")
		}
		if a := pol.Age; ageOn(pol) {
			f.maxAge, f.consoleMaxAge, f.expireWarning = daysOf(a.MaxS), daysOf(a.ConsoleMaxS), daysOf(a.WarningS)
		}
		if in := pol.Inactivity; inactiveOn(pol) {
			f.inactiveAccount, f.inactiveApp, f.inactiveWarning = daysOf(in.AccountS), daysOf(in.AppS), daysOf(in.WarningS)
		}
		if onSignInOn(pol) {
			f.onSignIn = pol.Breached.OnSignIn
		}
	}
	if pg := s.Page; pg != nil {
		e := pg.Effective
		f.generatorKind, f.generatorWords, f.genLen = e.Generator.Kind, strconv.Itoa(e.Generator.Words), strconv.Itoa(e.Generator.Length)
		f.orgName, f.support, f.terms = e.OrgName, e.SupportContacts, e.TermsURL
		f.subtitleUK, f.subtitleEN = e.SubtitleUK, e.SubtitleEN
		f.pagePassword, f.pageStyle, f.pageColor, f.pageBackground = e.Password, e.Style, e.Color, e.Background
		f.passwordName, f.usernameHint, f.usernameHintUK, f.usernameHintEN = e.DirectoryPasswordName, e.UsernameHint, e.UsernameHintUK, e.UsernameHintEN
		f.pageInstall = e.Install
	}
	if pr := s.Privacy; pr != nil {
		e := pr.Effective
		f.controller, f.address, f.contact, f.days = e.ControllerName, e.ControllerAddress, e.Contact, map[string]string{}
		for _, r := range pr.Ranges {
			f.days[r.Key] = strconv.Itoa(e.Days[r.Key])
		}
	}
	return f
}

// formFrom reads the form a browser sent.
func formFrom(r *http.Request) settingsForm {
	get := func(name string) string { return strings.TrimSpace(r.PostForm.Get(name)) }
	on := func(name string) bool { return r.PostForm.Get(name) != "" }
	days := map[string]string{}
	for _, n := range privacyNumbers {
		days[n.key] = get(n.key)
	}
	return settingsForm{
		minLength: get("min_length"), maxLength: get("max_length"), history: get("history"),
		upper: on("require_upper"), lower: on("require_lower"), digit: on("require_digit"), symbol: on("require_symbol"),
		ascii: on("ascii_only"), denyUsername: on("deny_username"),
		linkMinutes:   get("link_minutes"),
		generatorKind: get("generator_kind"), generatorWords: get("generator_words"), genLen: get("generator_length"),
		orgName: get("org_name"), support: strings.TrimSpace(strings.ReplaceAll(r.PostForm.Get("support_contacts"), "\r\n", "\n")),
		terms: get("terms_url"), subtitleUK: get("subtitle_uk"), subtitleEN: get("subtitle_en"),
		pagePassword: get(fieldPagePassword), pageStyle: get(fieldPageStyle), pageColor: get(fieldPageColor), pageBackground: get(fieldPageBackground),
		passwordName: get(fieldPasswordName), usernameHint: get(fieldUsernameHint),
		usernameHintUK: get(fieldUsernameHintUK), usernameHintEN: get(fieldUsernameHintEN), pageInstall: on(fieldPageInstall),
		controller: get(fieldController), address: get(fieldControllerAddress), contact: get(fieldContact), days: days,
		breachedLinks: strings.ReplaceAll(r.PostForm.Get(fieldBreachedURLs), "\r\n", "\n"),
		denyOrgWords:  on(fieldDenyOrgWords), denyWords: strings.ReplaceAll(r.PostForm.Get(fieldDenyWords), "\r\n", "\n"),
		breachedHours: get(fieldBreachedRefresh), breachedMax: get(fieldBreachedMax),
		maxAge: get(fieldMaxAge), consoleMaxAge: get(fieldConsoleMaxAge), expireWarning: get(fieldExpireWarning),
		inactiveAccount: get(fieldInactiveAccount), inactiveApp: get(fieldInactiveApp), inactiveWarning: get(fieldInactiveWarning),
		onSignIn: get(fieldOnSignIn),
	}
}

func (h *Handler) settings(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "settings.title")
	if !ok {
		return
	}
	s, err := h.core.AdminSettings(r.Context(), base.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	h.settingsPage(w, r, base, s, formOf(s), nil, nil, http.StatusOK)
}

// settingsPage writes the settings page. form holds the values of the
// fields; refused names the fields whose values were not accepted and
// names the user names found in the own hint under the user name.
func (h *Handler) settingsPage(w http.ResponseWriter, r *http.Request, base *panelPage, s core.Settings, form settingsForm, refused map[string]bool, names []string, status int) {
	p := settingsPage{panelPage: base, editable: map[string]bool{}, closed: s.Closed, names: names}
	for _, g := range s.Editable {
		p.editable[g] = true
	}
	p.Form = base.Admin() && len(p.editable) > 0
	p.fill(s, form, refused)
	p.saved(s, form)
	p.origins(s)
	if status != http.StatusOK {
		p.Error = p.T("settings.error")
	}
	if nt := s.NTHash; nt != nil {
		p.NT = &ntView{Enabled: nt.Enabled, Group: nt.Group, Accounts: p.Num(nt.Accounts)}
	}
	p.Lists = h.breachedState(r, &p, s)
	h.render.Render(w, status, "settings", p)
}

// fieldKeys are the keys of the configuration of the fields of the page.
var fieldKeys = map[string]string{ //nolint:gosec // G101: keys of the configuration, no credentials
	"link_minutes": "vault.link.ttl",
	"min_length":   "vault.policy.min_length", "max_length": "vault.policy.max_length",
	"require_upper": "vault.policy.require_upper", "require_lower": "vault.policy.require_lower",
	"require_digit": "vault.policy.require_digit", "require_symbol": "vault.policy.require_symbol",
	"ascii_only": "vault.policy.ascii_only", "deny_username": "vault.policy.deny_username", "history": "vault.policy.history",
	fieldDenyOrgWords: "vault.policy.deny_org_words", fieldDenyWords: "vault.policy.deny_words",
	fieldBreachedURLs: "vault.policy.breached_urls", fieldBreachedRefresh: "vault.policy.breached_refresh",
	fieldBreachedMax: "vault.policy.breached_max_entries", fieldOnSignIn: "vault.policy.breached_on_sign_in",
	fieldMaxAge: "vault.policy.max_age", fieldConsoleMaxAge: "vault.policy.console_max_age", fieldExpireWarning: "vault.policy.expire_warning",
	fieldInactiveAccount: "vault.policy.inactive_lock_after", fieldInactiveApp: "vault.policy.app_inactive_after",
	fieldInactiveWarning: "vault.policy.inactive_warning",
	"generator_kind":     "vault.generator.kind", "generator_words": "vault.generator.words", "generator_length": "vault.generator.length",
	"org_name": "web.portal.org_name", "support_contacts": "web.portal.support_contacts", "terms_url": "web.portal.terms_url",
	"subtitle_uk": "web.portal.subtitle.uk", "subtitle_en": "web.portal.subtitle.en", fieldPagePassword: "web.portal.password",
	fieldPageStyle: "web.portal.style", fieldPageColor: "web.portal.color", fieldPageBackground: "web.portal.background",
	fieldPasswordName: "web.portal.directory_password_name", fieldUsernameHint: "web.portal.username_hint",
	fieldUsernameHintUK: "web.portal.username_hint_text.uk", fieldUsernameHintEN: "web.portal.username_hint_text.en",
	fieldPageInstall: "web.portal.install",
	fieldController:  "privacy.controller_name", fieldControllerAddress: "privacy.controller_address", fieldContact: "privacy.contact",
	"grace_days": "privacy.grace_days", fieldAnonymiseDays: "privacy.anonymise_after_days",
	"copy_available_days": "privacy.copy_available_days", "postpone_max_days": "privacy.postpone_max_days",
	"mass_guard": "privacy.mass_guard", "breach_log_days": "privacy.breach_log_days", "change_notice_days": "privacy.change_notice_days",
	"signin_history_days": "privacy.signin_history_days", fieldValuesDays: "privacy.change_values_days",
}

// fieldOrigins name where the value of a field comes from; closedOrigins
// do it in a form for a value that is changed only there.
var (
	fieldOrigins = map[string]string{
		core.OriginFile: "settings.origin.file", core.OriginEnvironment: "settings.origin.environment",
		core.OriginConsole: "settings.origin.console",
	}
	closedOrigins = map[string]string{
		core.OriginFile: "settings.origin.file_only", core.OriginEnvironment: "settings.origin.environment_only",
	}
)

// origins says under every field where its value in force comes from
// (SPEC §33.10). In a form a value that the file or the environment gives
// has no field: it is changed there.
func (p *settingsPage) origins(s core.Settings) {
	for _, part := range [][]settingView{p.Links, p.Policy, p.Generator, p.Page, p.Privacy} {
		for i := range part {
			key, ok := fieldKeys[part[i].Name]
			if !ok {
				continue
			}
			text, ok := fieldOrigins[s.Origins[key]]
			if !ok {
				text = "settings.origin.default"
			}
			if given, closed := p.closed[key]; closed && p.Form && closedOrigins[given] != "" {
				text, part[i].Kind, part[i].Error = closedOrigins[given], fieldFixed, ""
			}
			part[i].Origin = p.T(text)
		}
	}
}

// fill builds the values of the page from the settings.
func (p *settingsPage) fill(s core.Settings, form settingsForm, refused map[string]bool) {
	f := settingFields{p: p, refused: refused}
	cat := p.Catalog()
	link := f.number("settings.link.", "link_minutes", cat.Span(time.Duration(s.Link.EffectiveS)*time.Second), form.linkMinutes,
		int(s.Link.MinS/60), int(s.Link.MaxS/60), p.T("settings.unit.minutes"))
	p.Links = []settingView{link}
	if pol := s.Policy; pol != nil && p.Vault() {
		e := pol.Effective
		chars := p.T("settings.unit.characters")
		minLength := f.number("settings.min_length.", "min_length", p.N("settings.characters", e.MinLength), form.minLength,
			core.PolicyMinLength, core.PolicyMaxMinLength, chars)
		for _, w := range pol.Warnings {
			switch w {
			case "min_length":
				minLength.Warning = p.T("settings.min_length.warning")
			case "breached_check":
				p.Breached = p.T("settings.breached.warning")
			}
		}
		history := p.T("settings.history.off")
		if e.History > 0 {
			history = p.N("settings.history.count", e.History)
		}
		maxLength := f.number("settings.max_length.", "max_length", p.N("settings.characters", e.MaxLength), form.maxLength, core.PolicyMinLength, core.PolicyMaxLength, chars)
		if refused[fieldOrder] {
			maxLength.Error = p.T("settings.max_length.error")
		}
		p.Policy = []settingView{minLength, maxLength,
			f.check("settings.require_upper.", "require_upper", e.RequireUpper, form.upper),
			f.check("settings.require_lower.", "require_lower", e.RequireLower, form.lower),
			f.check("settings.require_digit.", "require_digit", e.RequireDigit, form.digit),
			f.check("settings.require_symbol.", "require_symbol", e.RequireSymbol, form.symbol),
			f.check("settings.ascii_only.", "ascii_only", e.ASCIIOnly, form.ascii),
			f.check("settings.deny_username.", "deny_username", e.DenyUsername, form.denyUsername),
			f.number("settings.history.", "history", history, form.history, 0, core.PolicyMaxHistory, ""),
		}
		if wordsOn(pol) {
			p.Policy = append(p.Policy, f.orgWords(pol, form)...)
		}
		if breachedOn(pol) {
			p.Policy = append(p.Policy, f.breached(pol.Breached, form)...)
		}
		if onSignInOn(pol) {
			p.Policy = append(p.Policy, f.onSignIn(pol.Breached, form))
		}
		if ageOn(pol) {
			p.Policy = append(p.Policy, f.ageFields(pol, form)...)
		}
		if inactiveOn(pol) {
			p.Policy = append(p.Policy, f.inactiveFields(pol, form)...)
		}
	}
	if pg := s.Page; pg != nil && p.Vault() {
		e := pg.Effective
		words, chars := p.T("settings.generator.kind.words"), p.T("settings.generator.kind.chars")
		kind := f.item("settings.generator.kind.", "generator_kind", chars)
		if e.Generator.Kind == core.GeneratorWords {
			kind.Value = words
		}
		kind.Kind = fieldChoice
		kind.Options = []optionView{
			{Value: core.GeneratorWords, Label: words, Checked: form.generatorKind == core.GeneratorWords},
			{Value: core.GeneratorChars, Label: chars, Checked: form.generatorKind != core.GeneratorWords},
		}
		p.Generator = []settingView{kind,
			f.number("settings.generator.words.", "generator_words", p.Num(e.Generator.Words), form.generatorWords, core.GeneratorMinWords, core.GeneratorMaxWords, ""),
			f.number("settings.generator.length.", "generator_length", p.N("settings.characters", e.Generator.Length), form.genLen,
				core.GeneratorMinLength, core.GeneratorMaxLength, p.T("settings.unit.characters")),
		}
	}
	if pg := s.Page; pg != nil {
		e := pg.Effective
		p.Page = append(f.usernameHint(e, form, p.names),
			f.text("settings.org_name.", "org_name", e.OrgName, form.orgName, fieldText, core.OrgNameMaxLen),
			f.text("settings.support.", "support_contacts", e.SupportContacts, form.support, fieldArea, core.SupportMaxLen),
			f.terms(f.text("settings.terms.", "terms_url", e.TermsURL, form.terms, fieldURL, core.TermsMaxLen)),
			f.subtitle("settings.subtitle_uk.", "subtitle_uk", e.SubtitleUK, form.subtitleUK),
			f.subtitle("settings.subtitle_en.", "subtitle_en", e.SubtitleEN, form.subtitleEN),
			f.look("settings.page_style.", fieldPageStyle, sampleStyle, core.PageStyles, e.Style, form.pageStyle, e),
			f.look("settings.page_color.", fieldPageColor, sampleColor, core.PageColors, e.Color, form.pageColor, e),
			f.look("settings.page_background.", fieldPageBackground, sampleBackground, core.PageBackgrounds, e.Background, form.pageBackground, e),
			f.check("settings.page_install.", fieldPageInstall, e.Install, form.pageInstall),
		)
		if e.DirectoryPasswordName != "" {
			p.Page = append([]settingView{f.passwordName(e.DirectoryPasswordName, form.passwordName)}, p.Page...)
		}
		if e.Password != "" {
			p.Page = append([]settingView{f.pagePassword(e.Password, form)}, p.Page...)
		}
	}
	if pr := s.Privacy; pr != nil {
		p.Privacy = f.privacy(pr, form)
	}
}

// saved marks the values saved in the console of the keys it does not
// decide: they are kept, but do not apply.
func (p *settingsPage) saved(s core.Settings, form settingsForm) {
	kept := s
	kept.Link.EffectiveS = s.Link.ConfiguredS
	if v := s.Link.StoredS; v != nil {
		kept.Link.EffectiveS = *v
	}
	if pol := s.Policy; pol != nil {
		c := *pol
		c.Effective, c.Warnings = policyWith(pol.Configured, pol.Stored), nil
		c.Breached = breachedWith(pol.Breached, pol.Stored)
		c.Age = ageWith(pol.Age, pol.Stored)
		c.Inactivity = inactiveWith(pol.Inactivity, pol.Stored)
		kept.Policy = &c
	}
	if pg := s.Page; pg != nil {
		c := *pg
		c.Effective = pageWith(pg.Configured, pg.Stored)
		kept.Page = &c
	}
	if pr := s.Privacy; pr != nil {
		c := *pr
		c.Effective = privacyWith(pr.Configured, pr.Stored)
		kept.Privacy = &c
	}
	shadow := settingsPage{panelPage: p.panelPage}
	shadow.fill(kept, form, nil)
	for _, part := range []struct{ in, saved []settingView }{
		{p.Links, shadow.Links}, {p.Policy, shadow.Policy}, {p.Generator, shadow.Generator}, {p.Page, shadow.Page}, {p.Privacy, shadow.Privacy},
	} {
		if len(part.in) != len(part.saved) {
			continue
		}
		for i := range part.in {
			if _, closed := p.closed[fieldKeys[part.in[i].Name]]; closed && part.in[i].Value != part.saved[i].Value {
				part.in[i].Saved = p.T("settings.saved_here", "value", part.saved[i].Value)
			}
		}
	}
}

// policyWith is the policy the values saved in the console would make.
func policyWith(c core.Policy, o core.PolicyOverride) core.Policy {
	setInt(&c.MinLength, o.MinLength)
	setInt(&c.MaxLength, o.MaxLength)
	setInt(&c.History, o.History)
	setBool(&c.RequireUpper, o.RequireUpper)
	setBool(&c.RequireLower, o.RequireLower)
	setBool(&c.RequireDigit, o.RequireDigit)
	setBool(&c.RequireSymbol, o.RequireSymbol)
	setBool(&c.ASCIIOnly, o.ASCIIOnly)
	setBool(&c.DenyUsername, o.DenyUsername)
	setBool(&c.DenyOrgWords, o.DenyOrgWords)
	if o.DenyWords != nil {
		c.DenyWords = *o.DenyWords
	}
	return c
}

// pageWith is the password page the values saved in the console would
// make.
func pageWith(c core.UserPageSettings, o core.UserPageOverride) core.UserPageSettings {
	setString(&c.Generator.Kind, o.Generator.Kind)
	setInt(&c.Generator.Words, o.Generator.Words)
	setInt(&c.Generator.Length, o.Generator.Length)
	setString(&c.OrgName, o.OrgName)
	setString(&c.SupportContacts, o.SupportContacts)
	setString(&c.TermsURL, o.TermsURL)
	setString(&c.SubtitleUK, o.SubtitleUK)
	setString(&c.SubtitleEN, o.SubtitleEN)
	setString(&c.Style, o.Style)
	setString(&c.Color, o.Color)
	setString(&c.Background, o.Background)
	setString(&c.UsernameHint, o.UsernameHint)
	setString(&c.UsernameHintUK, o.UsernameHintUK)
	setString(&c.UsernameHintEN, o.UsernameHintEN)
	setBool(&c.Install, o.Install)
	if c.DirectoryPasswordName != "" {
		setString(&c.DirectoryPasswordName, o.DirectoryPasswordName)
	}
	if c.Password != "" {
		setString(&c.Password, o.Password)
	}
	return c
}

// privacyWith is the terms of personal data the values saved in the
// console would make.
func privacyWith(c core.PrivacyTerms, o core.PrivacyOverride) core.PrivacyTerms {
	setString(&c.ControllerName, o.ControllerName)
	setString(&c.ControllerAddress, o.ControllerAddress)
	setString(&c.Contact, o.Contact)
	days := make(map[string]int, len(c.Days))
	for k, v := range c.Days {
		days[k] = v
	}
	for k, v := range o.Days {
		days[k] = v
	}
	c.Days = days
	return c
}

func setInt(dst *int, v *int) {
	if v != nil {
		*dst = *v
	}
}

func setBool(dst *bool, v *bool) {
	if v != nil {
		*dst = *v
	}
}

func setString(dst *string, v *string) {
	if v != nil {
		*dst = *v
	}
}

// settingFields builds the views of the values of the settings page.
type settingFields struct {
	p *settingsPage
	// refused names the fields whose values were not accepted.
	refused map[string]bool
}

// item takes the prefix of the texts of a value: its label and hint.
func (f settingFields) item(prefix, name, value string) settingView {
	return settingView{Label: f.p.T(prefix + "label"), Hint: f.p.T(prefix + "hint"), Value: value, Name: name, Kind: fieldText, Input: value}
}

// fieldPagePassword is the choice of the password that opens the user
// page (SPEC §35.7).
const fieldPagePassword = "page_password"

// pagePassword is that choice. The risk of the password of the directory
// is shown wherever it can be chosen and while it is in force.
func (f settingFields) pagePassword(effective string, form settingsForm) settingView {
	const prefix = "settings.page_password."
	own, directory := f.p.T(prefix+"aldap"), f.p.T(prefix+"directory")
	v := f.item(prefix, fieldPagePassword, own)
	if effective == core.PagePasswordDirectory {
		v.Value = directory
	}
	v.Kind = fieldChoice
	v.Options = []optionView{
		{Value: core.PagePasswordAldap, Label: own, Checked: form.pagePassword != core.PagePasswordDirectory},
		{Value: core.PagePasswordDirectory, Label: directory, Checked: form.pagePassword == core.PagePasswordDirectory},
	}
	if effective == core.PagePasswordDirectory || f.p.Editable(core.GroupPortal) {
		v.Warning = f.p.T(prefix + "warning")
	}
	if f.refused[fieldPagePassword] {
		v.Error = f.p.T(prefix + "error")
	}
	return v
}

// Fields of the look of the user page (SPEC §40.3).
const (
	fieldPageStyle      = "page_style"
	fieldPageColor      = "page_color"
	fieldPageBackground = "page_background"
)

// look is a choice from the ready values of the look of the user page,
// each with a sample. A style and a background are drawn in the color in
// force; a background is drawn as in the style plain, the only one it has
// an effect with.
func (f settingFields) look(prefix, name, sample string, values []string, effective, chosen string, page core.UserPageSettings) settingView {
	v := f.item(prefix, name, "")
	v.Kind = fieldChoice
	for _, value := range values {
		o := optionView{Value: value, Label: f.p.T(prefix + "value." + value), Checked: value == chosen, Sample: sample, Color: page.Color}
		switch sample {
		case sampleColor:
			o.Color = value
		case sampleStyle:
			o.Style, o.Background = value, page.Background
		default:
			o.Background = value
		}
		if value == effective {
			v.Value = o.Label
		}
		v.Options = append(v.Options, o)
	}
	if f.refused[name] {
		v.Error = f.p.T("settings.choice_error")
	}
	return v
}

func (f settingFields) number(prefix, name, value, input string, minValue, maxValue int, unit string) settingView {
	v := f.item(prefix, name, value)
	v.Kind, v.Input, v.Min, v.Max, v.Unit = fieldNumber, input, minValue, maxValue, unit
	if f.p.Form {
		v.Hint = f.p.T("settings.bounds", "hint", v.Hint, "min", f.p.Num(minValue), "max", f.p.Num(maxValue))
	}
	if f.refused[name] {
		v.Error = f.p.T("settings.number_error", "min", f.p.Num(minValue), "max", f.p.Num(maxValue))
	}
	return v
}

func (f settingFields) check(prefix, name string, effective, checked bool) settingView {
	v := f.item(prefix, name, f.p.T("settings.no"))
	if effective {
		v.Value = f.p.T("settings.yes")
	}
	v.Kind, v.Checked = fieldCheck, checked
	return v
}

func (f settingFields) text(prefix, name, effective, input, kind string, limit int) settingView {
	v := f.item(prefix, name, orDash(effective))
	v.Kind, v.Input, v.Max = kind, input, limit
	if f.refused[name] {
		v.Error = f.p.N("settings.text_error", limit)
	}
	return v
}

// subtitle is a line of the header of the password page; empty: the
// line of the mode.
func (f settingFields) subtitle(prefix, name, effective, input string) settingView {
	v := f.text(prefix, name, effective, input, fieldText, core.OrgNameMaxLen)
	if effective == "" {
		v.Value = f.p.T(prefix + "empty")
	}
	return v
}

// terms takes the message of a refused address: the scheme, not the
// length, is what is usually wrong.
func (f settingFields) terms(v settingView) settingView {
	if v.Error != "" {
		v.Error = f.p.T("settings.terms.error")
	}
	return v
}

// privacy builds the values of the section of personal data.
func (f settingFields) privacy(pr *core.PrivacySettings, form settingsForm) []settingView {
	p := f.p
	e := pr.Effective
	contact := f.text("settings.privacy.contact.", fieldContact, e.Contact, form.contact, fieldText, core.PrivacyContactMaxLen)
	contact.Mono = true
	out := []settingView{
		f.text("settings.privacy.controller.", fieldController, e.ControllerName, form.controller, fieldText, core.ControllerNameMaxLen),
		f.text("settings.privacy.address.", fieldControllerAddress, e.ControllerAddress, form.address, fieldText, core.ControllerAddressMaxLen),
		contact,
	}
	for _, n := range privacyNumbers {
		rg, ok := privacyRange(pr, n.key)
		if !ok {
			continue
		}
		plural, unit := "settings.days", p.T("settings.unit.days")
		if n.key == privacyAccounts {
			plural, unit = "settings.accounts", p.T("settings.unit.accounts")
		}
		prefix := n.prefix
		if n.key == fieldValuesDays && p.Standalone() {
			prefix = "settings.privacy.person_values." // the log has the data of people too
		}
		v := f.number(prefix, n.key, p.N(plural, e.Days[n.key]), form.days[n.key], rg.Min, rg.Max, unit)
		if n.key == fieldValuesDays && f.refused[fieldValuesOrder] {
			v.Error = p.T("settings.privacy.change_values.too_long")
		}
		out = append(out, v)
	}
	return out
}

// pick decides what the storage keeps for one value: a value the form
// did not change keeps what is stored, a value equal to the
// configuration is not stored, any other value is.
func pick[T comparable](submitted, effective, configured T, stored *T) *T {
	switch submitted {
	case effective:
		return stored
	case configured:
		return nil
	}
	return &submitted
}

// privacyRange returns the bounds of a number of personal data.
func privacyRange(s *core.PrivacySettings, key string) (core.PrivacyRange, bool) {
	for _, r := range s.Ranges {
		if r.Key == key {
			return r, true
		}
	}
	return core.PrivacyRange{}, false
}

// privacyText reports a text of personal data the core takes: within its
// length, without line breaks or other control characters.
func privacyText(s string, limit int) bool {
	return utf8.ValidString(s) && utf8.RuneCountInString(s) <= limit && strings.IndexFunc(s, unicode.IsControl) < 0
}

// intField reads a whole number within its bounds.
func intField(value string, minValue, maxValue int) (int, bool) {
	n, err := strconv.Atoi(value)
	return n, err == nil && n >= minValue && n <= maxValue
}

// fields are the values of the form by the name of the field.
func (f *settingsForm) fields() map[string]any {
	return map[string]any{
		"link_minutes": &f.linkMinutes, "min_length": &f.minLength, "max_length": &f.maxLength, "history": &f.history,
		"require_upper": &f.upper, "require_lower": &f.lower, "require_digit": &f.digit, "require_symbol": &f.symbol,
		"ascii_only": &f.ascii, "deny_username": &f.denyUsername, fieldDenyOrgWords: &f.denyOrgWords, fieldDenyWords: &f.denyWords,
		fieldBreachedURLs: &f.breachedLinks, fieldBreachedRefresh: &f.breachedHours, fieldBreachedMax: &f.breachedMax, fieldOnSignIn: &f.onSignIn,
		fieldMaxAge: &f.maxAge, fieldConsoleMaxAge: &f.consoleMaxAge, fieldExpireWarning: &f.expireWarning,
		fieldInactiveAccount: &f.inactiveAccount, fieldInactiveApp: &f.inactiveApp, fieldInactiveWarning: &f.inactiveWarning,
		"generator_kind": &f.generatorKind, "generator_words": &f.generatorWords, "generator_length": &f.genLen,
		"org_name": &f.orgName, "support_contacts": &f.support, "terms_url": &f.terms, "subtitle_uk": &f.subtitleUK, "subtitle_en": &f.subtitleEN,
		fieldPagePassword: &f.pagePassword, fieldPageStyle: &f.pageStyle, fieldPageColor: &f.pageColor, fieldPageBackground: &f.pageBackground,
		fieldPasswordName: &f.passwordName, fieldUsernameHint: &f.usernameHint, fieldUsernameHintUK: &f.usernameHintUK,
		fieldUsernameHintEN: &f.usernameHintEN, fieldPageInstall: &f.pageInstall,
		fieldController: &f.controller, fieldControllerAddress: &f.address, fieldContact: &f.contact,
	}
}

// keep puts the values in force into the fields the page does not have:
// of the keys the console does not decide. Such a value changes nothing,
// whatever the browser sent.
func (f *settingsForm) keep(s core.Settings) {
	now := formOf(s)
	to, from := f.fields(), now.fields()
	for name, key := range fieldKeys {
		if _, closed := s.Closed[key]; !closed {
			continue
		}
		switch v := to[name].(type) {
		case *string:
			*v = *from[name].(*string) //nolint:errcheck,forcetypeassert // both maps come from one list
		case *bool:
			*v = *from[name].(*bool) //nolint:errcheck,forcetypeassert // as above
		default: // a number of personal data
			f.days[name] = now.days[name]
		}
	}
}

// update turns the form into the set of values the storage keeps. It
// returns the names of the fields whose values are out of bounds.
func (f settingsForm) update(s core.Settings, vault bool, editable map[string]bool) (core.SettingsUpdate, map[string]bool) {
	f.keep(s)
	var up core.SettingsUpdate
	bad := map[string]bool{}
	num := func(name, value string, minValue, maxValue int) int {
		n, ok := intField(value, minValue, maxValue)
		if !ok {
			bad[name] = true
		}
		return n
	}
	// A group the console may not change keeps what is stored: the form
	// has no fields for it.
	up.LinkTTLS = s.Link.StoredS
	if editable[core.GroupLink] {
		minutes := int64(num("link_minutes", f.linkMinutes, int(s.Link.MinS/60), int(s.Link.MaxS/60)))
		switch {
		case minutes == s.Link.EffectiveS/60:
		case minutes*60 != s.Link.ConfiguredS:
			ttl := minutes * 60
			up.LinkTTLS = &ttl
		default:
			up.LinkTTLS = nil
		}
	}
	if pol := s.Policy; pol != nil && vault {
		st := pol.Stored
		up.Policy = &st
		if editable[core.GroupPolicy] {
			up.Policy = f.policy(pol, num, bad)
		}
	}
	if pg := s.Page; pg != nil {
		out := pg.Stored
		if editable[core.GroupGenerator] && vault {
			out.Generator = f.generator(pg, num, bad)
		}
		if editable[core.GroupPortal] {
			f.portal(pg, &out, bad)
		}
		up.Page = &out
	}
	if pr := s.Privacy; pr != nil {
		st := pr.Stored
		up.Privacy = &st
		if editable[core.GroupPrivacy] {
			up.Privacy = f.privacy(pr, num, bad)
		}
	}
	return up, bad
}

// policy turns the fields of the password policy into the values the
// storage keeps.
func (f settingsForm) policy(pol *core.PolicySettings, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) *core.PolicyOverride {
	e, c, st := pol.Effective, pol.Configured, pol.Stored
	minLength := num("min_length", f.minLength, core.PolicyMinLength, core.PolicyMaxMinLength)
	maxLength := num("max_length", f.maxLength, core.PolicyMinLength, core.PolicyMaxLength)
	if !bad["min_length"] && !bad["max_length"] && maxLength < minLength {
		bad[fieldOrder] = true
	}
	history := num("history", f.history, 0, core.PolicyMaxHistory)
	out := &core.PolicyOverride{
		MinLength: pick(minLength, e.MinLength, c.MinLength, st.MinLength), MaxLength: pick(maxLength, e.MaxLength, c.MaxLength, st.MaxLength),
		RequireUpper: pick(f.upper, e.RequireUpper, c.RequireUpper, st.RequireUpper), RequireLower: pick(f.lower, e.RequireLower, c.RequireLower, st.RequireLower),
		RequireDigit: pick(f.digit, e.RequireDigit, c.RequireDigit, st.RequireDigit), RequireSymbol: pick(f.symbol, e.RequireSymbol, c.RequireSymbol, st.RequireSymbol),
		ASCIIOnly: pick(f.ascii, e.ASCIIOnly, c.ASCIIOnly, st.ASCIIOnly), DenyUsername: pick(f.denyUsername, e.DenyUsername, c.DenyUsername, st.DenyUsername),
		History: pick(history, e.History, c.History, st.History),
		// The words of the organization and the lists by link keep what is
		// stored unless the page has their fields.
		DenyOrgWords: st.DenyOrgWords, DenyWords: st.DenyWords,
		BreachedURLs: st.BreachedURLs, BreachedRefresh: st.BreachedRefresh, BreachedMaxEntries: st.BreachedMaxEntries,
		// So does the age of passwords and what a sign-in with a breached
		// password does.
		MaxAge: st.MaxAge, ConsoleMaxAge: st.ConsoleMaxAge, ExpireWarning: st.ExpireWarning,
		BreachedOnSignIn: st.BreachedOnSignIn,
		// And the lock for inactivity.
		InactiveLockAfter: st.InactiveLockAfter, AppInactiveAfter: st.AppInactiveAfter, InactiveWarning: st.InactiveWarning,
	}
	if wordsOn(pol) {
		f.orgWords(pol, out, bad)
	}
	if breachedOn(pol) {
		f.breached(pol, out, num, bad)
	}
	if onSignInOn(pol) {
		f.onSignInOf(pol, out, bad)
	}
	if ageOn(pol) {
		f.age(pol, out, num, bad)
	}
	if inactiveOn(pol) {
		f.inactive(pol, out, num, bad)
	}
	return out
}

// generator turns the fields of the password generator into the values
// the storage keeps.
func (f settingsForm) generator(pg *core.PageSettings, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) core.GeneratorOverride {
	e, c, st := pg.Effective.Generator, pg.Configured.Generator, pg.Stored.Generator
	kind := f.generatorKind
	if kind != core.GeneratorWords && kind != core.GeneratorChars {
		bad["generator_kind"] = true
	}
	words := num("generator_words", f.generatorWords, core.GeneratorMinWords, core.GeneratorMaxWords)
	length := num("generator_length", f.genLen, core.GeneratorMinLength, core.GeneratorMaxLength)
	return core.GeneratorOverride{Kind: pick(kind, e.Kind, c.Kind, st.Kind),
		Words: pick(words, e.Words, c.Words, st.Words), Length: pick(length, e.Length, c.Length, st.Length)}
}

// portal turns the fields of the password page into the values the
// storage keeps.
func (f settingsForm) portal(pg *core.PageSettings, out *core.UserPageOverride, bad map[string]bool) {
	e, c, st := pg.Effective, pg.Configured, pg.Stored
	if utf8.RuneCountInString(f.orgName) > core.OrgNameMaxLen || strings.ContainsAny(f.orgName, "\r\n") {
		bad["org_name"] = true
	}
	if utf8.RuneCountInString(f.support) > core.SupportMaxLen {
		bad["support_contacts"] = true
	}
	if f.terms != "" && !termsURL(f.terms) {
		bad["terms_url"] = true
	}
	for name, v := range map[string]string{"subtitle_uk": f.subtitleUK, "subtitle_en": f.subtitleEN} {
		if !oneLine(v, core.OrgNameMaxLen) {
			bad[name] = true
		}
	}
	if e.Password != "" {
		if f.pagePassword != core.PagePasswordAldap && f.pagePassword != core.PagePasswordDirectory {
			bad[fieldPagePassword] = true
		}
		out.Password = pick(f.pagePassword, e.Password, c.Password, st.Password)
	}
	f.pageTexts(pg, out, bad)
	if !slices.Contains(core.PageStyles, f.pageStyle) {
		bad[fieldPageStyle] = true
	}
	if !slices.Contains(core.PageColors, f.pageColor) {
		bad[fieldPageColor] = true
	}
	if !slices.Contains(core.PageBackgrounds, f.pageBackground) {
		bad[fieldPageBackground] = true
	}
	out.Style = pick(f.pageStyle, e.Style, c.Style, st.Style)
	out.Color = pick(f.pageColor, e.Color, c.Color, st.Color)
	out.Background = pick(f.pageBackground, e.Background, c.Background, st.Background)
	out.Install = pick(f.pageInstall, e.Install, c.Install, st.Install)
	out.OrgName = pick(f.orgName, e.OrgName, c.OrgName, st.OrgName)
	out.SupportContacts = pick(f.support, e.SupportContacts, c.SupportContacts, st.SupportContacts)
	out.TermsURL = pick(f.terms, e.TermsURL, c.TermsURL, st.TermsURL)
	out.SubtitleUK = pick(f.subtitleUK, e.SubtitleUK, c.SubtitleUK, st.SubtitleUK)
	out.SubtitleEN = pick(f.subtitleEN, e.SubtitleEN, c.SubtitleEN, st.SubtitleEN)
}

// privacy turns the fields of personal data into the values the storage
// keeps. A number the form has no field for keeps its stored value: the
// request replaces the whole set.
func (f settingsForm) privacy(pr *core.PrivacySettings, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) *core.PrivacyOverride {
	e, c, st := pr.Effective, pr.Configured, pr.Stored
	if !privacyText(f.controller, core.ControllerNameMaxLen) {
		bad[fieldController] = true
	}
	if !privacyText(f.address, core.ControllerAddressMaxLen) {
		bad[fieldControllerAddress] = true
	}
	if !privacyText(f.contact, core.PrivacyContactMaxLen) {
		bad[fieldContact] = true
	}
	out := &core.PrivacyOverride{
		ControllerName:    pick(f.controller, e.ControllerName, c.ControllerName, st.ControllerName),
		ControllerAddress: pick(f.address, e.ControllerAddress, c.ControllerAddress, st.ControllerAddress),
		Contact:           pick(f.contact, e.Contact, c.Contact, st.Contact),
		Days:              map[string]int{},
	}
	shown := map[string]bool{}
	for _, n := range privacyNumbers {
		shown[n.key] = true
	}
	for _, r := range pr.Ranges {
		var stored *int
		if v, ok := st.Days[r.Key]; ok {
			stored = &v
		}
		if !shown[r.Key] {
			if stored != nil {
				out.Days[r.Key] = *stored
			}
			continue
		}
		if v := pick(num(r.Key, f.days[r.Key], r.Min, r.Max), e.Days[r.Key], c.Days[r.Key], stored); v != nil {
			out.Days[r.Key] = *v
		}
	}
	values, _ := strconv.Atoi(f.days[fieldValuesDays])       //nolint:errcheck // a value that is no number is refused above
	anonymise, _ := strconv.Atoi(f.days[fieldAnonymiseDays]) //nolint:errcheck // as above
	if !bad[fieldValuesDays] && !bad[fieldAnonymiseDays] && values > anonymise {
		bad[fieldValuesOrder] = true
	}
	return out
}

func (h *Handler) settingsSave(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "settings.title")
	if !ok {
		return
	}
	s, err := h.core.AdminSettings(r.Context(), p.who)
	if err != nil {
		h.refused(w, r, err)
		return
	}
	form := formFrom(r)
	editable := map[string]bool{}
	for _, g := range s.Editable {
		editable[g] = true
	}
	if len(editable) == 0 && p.Admin() {
		web.Redirect(w, withNotice(pathSettings, "not-allowed"))
		return
	}
	up, bad := form.update(s, p.Vault(), editable)
	if len(bad) > 0 {
		h.settingsPage(w, r, p, s, form, bad, nil, http.StatusUnprocessableEntity)
		return
	}
	up.ConfirmNames = confirmedNames(r)
	var putErr error
	var names []string
	switch h.run(w, r, p, pathSettings, func() error {
		_, putErr = h.core.AdminSettingsPut(r.Context(), p.who, up)
		if names = hintNames(putErr); names != nil {
			return core.ErrInvalid // nothing was saved: the form asks to confirm
		}
		return putErr
	}) {
	case done:
		web.Redirect(w, withNotice(pathSettings, "saved"))
	case invalid:
		// The core refused a value the form let through.
		h.settingsPage(w, r, p, s, form, refusedFields(putErr), names, http.StatusUnprocessableEntity)
	case answered:
	}
}

// refusedFields names the fields of the lists by link, of a sign-in with
// a breached password, of the age of passwords and of the words of the
// organization a refusal of the core is about; only the core tells an
// address of the internal network or a link that repeats another one
// after the shortened lines are put back. The text of the core is never
// shown.
func refusedFields(err error) map[string]bool {
	var refusal *core.Error
	if !errors.As(err, &refusal) {
		return nil
	}
	out := map[string]bool{}
	for key, field := range map[string]string{"breached_urls": fieldBreachedURLs, "breached_refresh": fieldBreachedRefresh, "breached_max_entries": fieldBreachedMax,
		fieldMaxAge: fieldMaxAge, fieldConsoleMaxAge: fieldConsoleMaxAge, fieldExpireWarning: fieldExpireWarning, fieldOnSignIn: fieldOnSignIn,
		fieldInactiveAccount: fieldInactiveAccount, fieldInactiveApp: fieldInactiveApp, fieldInactiveWarning: fieldInactiveWarning, fieldDenyWords: fieldDenyWords} {
		if strings.Contains(refusal.Message, "vault.policy."+key) {
			out[field] = true
		}
	}
	return out
}

// termsURL reports an address the core takes for the rules of use: the
// rule of config.CheckTermsURL, checked here so that the form names the
// field (a test compares the two).
func termsURL(raw string) bool {
	if len(raw) > core.TermsMaxLen || !utf8.ValidString(raw) || !strings.HasPrefix(raw, "https://") {
		return false
	}
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == '\\' {
			return false
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Opaque != "" {
		return false
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		return err == nil && n >= 1 && n <= 65535
	}
	return !strings.HasSuffix(u.Host, ":")
}

func orDash(s string) string {
	if s == "" {
		return "—"
	}
	return s
}

// headView is the heading of a group of values: a group the console may
// not change says so to an administrator.
type headView struct {
	ID, Title, Chip string
	ReadOnly        bool
}

// Head describes the heading of the group of values.
func (p settingsPage) Head(id, titleKey, group string) headView {
	return headView{ID: id, Title: p.T(titleKey), Chip: p.T("settings.read_only"), ReadOnly: p.ReadOnly(group)}
}
