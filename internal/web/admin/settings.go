package admin

import (
	"net/http"
	"net/url"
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
)

// fieldOrder marks a longest password that is shorter than the shortest.
const fieldOrder = "max_length_order"

// Names of the texts of personal data in the settings form.
const (
	fieldController = "controller_name"
	fieldContact    = "privacy_contact"
)

// privacyNumbers are the numbers of personal data in the order of the
// page: the key the core names them by (the field of the form), the prefix
// of their texts and their unit. A key the core does not send has no
// field.
var privacyNumbers = []struct{ key, prefix string }{
	{"grace_days", "settings.privacy.grace."}, {"anonymise_after_days", "settings.privacy.anonymise."},
	{"copy_available_days", "settings.privacy.copy."}, {"postpone_max_days", "settings.privacy.postpone."},
	{"mass_guard", "settings.privacy.mass_guard."}, {"breach_log_days", "settings.privacy.breach."},
	{"change_notice_days", "settings.privacy.changes."},
}

// privacyAccounts is the number of personal data counted in accounts; the
// others are days.
const privacyAccounts = "mass_guard"

// optionView is one choice of a field.
type optionView struct {
	Value   string
	Label   string
	Checked bool
}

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
	// Form is true for an administrator who may change the values.
	Form bool
	// NT is the state of the NT hashes; nil without own passwords.
	NT *ntView
}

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
func (p settingsPage) Part(items []settingView) partView { return partView{Form: p.Form, Items: items} }

// settingsForm holds the values of the settings form.
type settingsForm struct {
	minLength, maxLength, history         string
	upper, lower, digit, symbol, ascii    bool
	denyUsername                          bool
	linkMinutes                           string
	generatorKind, generatorWords, genLen string
	orgName, support, terms               string
	controller, contact                   string
	// days holds the numbers of personal data by their key.
	days map[string]string
}

// formOf fills the form with the values in force.
func formOf(s core.Settings) settingsForm {
	f := settingsForm{linkMinutes: strconv.FormatInt(s.Link.EffectiveS/60, 10)}
	if pol := s.Policy; pol != nil {
		e := pol.Effective
		f.minLength, f.maxLength, f.history = strconv.Itoa(e.MinLength), strconv.Itoa(e.MaxLength), strconv.Itoa(e.History)
		f.upper, f.lower, f.digit, f.symbol, f.ascii, f.denyUsername = e.RequireUpper, e.RequireLower, e.RequireDigit, e.RequireSymbol, e.ASCIIOnly, e.DenyUsername
	}
	if pg := s.Page; pg != nil {
		e := pg.Effective
		f.generatorKind, f.generatorWords, f.genLen = e.Generator.Kind, strconv.Itoa(e.Generator.Words), strconv.Itoa(e.Generator.Length)
		f.orgName, f.support, f.terms = e.OrgName, e.SupportContacts, e.TermsURL
	}
	if pr := s.Privacy; pr != nil {
		e := pr.Effective
		f.controller, f.contact, f.days = e.ControllerName, e.Contact, map[string]string{}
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
		terms:      get("terms_url"),
		controller: get(fieldController), contact: get(fieldContact), days: days,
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
	h.settingsPage(w, base, s, formOf(s), nil, http.StatusOK)
}

// settingsPage writes the settings page. form holds the values of the
// fields; refused names the fields whose values were not accepted.
func (h *Handler) settingsPage(w http.ResponseWriter, base *panelPage, s core.Settings, form settingsForm, refused map[string]bool, status int) {
	p := settingsPage{panelPage: base, Form: base.Admin()}
	f := settingFields{p: &p, refused: refused}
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
		p.Page = []settingView{
			f.text("settings.org_name.", "org_name", e.OrgName, form.orgName, fieldText, core.OrgNameMaxLen),
			f.text("settings.support.", "support_contacts", e.SupportContacts, form.support, fieldArea, core.SupportMaxLen),
			f.terms(f.text("settings.terms.", "terms_url", e.TermsURL, form.terms, fieldURL, core.TermsMaxLen)),
		}
	}
	if pr := s.Privacy; pr != nil && p.Vault() {
		p.Privacy = f.privacy(pr, form)
	}
	if status != http.StatusOK {
		p.Error = p.T("settings.error")
	}
	if nt := s.NTHash; nt != nil {
		p.NT = &ntView{Enabled: nt.Enabled, Group: nt.Group, Accounts: p.Num(nt.Accounts)}
	}
	h.render.Render(w, status, "settings", p)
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
		out = append(out, f.number(n.prefix, n.key, p.N(plural, e.Days[n.key]), form.days[n.key], rg.Min, rg.Max, unit))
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

// update turns the form into the set of values the storage keeps. It
// returns the names of the fields whose values are out of bounds.
func (f settingsForm) update(s core.Settings, vault bool) (core.SettingsUpdate, map[string]bool) {
	var up core.SettingsUpdate
	bad := map[string]bool{}
	num := func(name, value string, minValue, maxValue int) int {
		n, ok := intField(value, minValue, maxValue)
		if !ok {
			bad[name] = true
		}
		return n
	}
	minutes := int64(num("link_minutes", f.linkMinutes, int(s.Link.MinS/60), int(s.Link.MaxS/60)))
	switch {
	case minutes == s.Link.EffectiveS/60:
		up.LinkTTLS = s.Link.StoredS
	case minutes*60 != s.Link.ConfiguredS:
		ttl := minutes * 60
		up.LinkTTLS = &ttl
	}
	if pol := s.Policy; pol != nil && vault {
		e, c, st := pol.Effective, pol.Configured, pol.Stored
		minLength := num("min_length", f.minLength, core.PolicyMinLength, core.PolicyMaxMinLength)
		maxLength := num("max_length", f.maxLength, core.PolicyMinLength, core.PolicyMaxLength)
		if !bad["min_length"] && !bad["max_length"] && maxLength < minLength {
			bad[fieldOrder] = true
		}
		history := num("history", f.history, 0, core.PolicyMaxHistory)
		up.Policy = &core.PolicyOverride{
			MinLength: pick(minLength, e.MinLength, c.MinLength, st.MinLength), MaxLength: pick(maxLength, e.MaxLength, c.MaxLength, st.MaxLength),
			RequireUpper: pick(f.upper, e.RequireUpper, c.RequireUpper, st.RequireUpper), RequireLower: pick(f.lower, e.RequireLower, c.RequireLower, st.RequireLower),
			RequireDigit: pick(f.digit, e.RequireDigit, c.RequireDigit, st.RequireDigit), RequireSymbol: pick(f.symbol, e.RequireSymbol, c.RequireSymbol, st.RequireSymbol),
			ASCIIOnly: pick(f.ascii, e.ASCIIOnly, c.ASCIIOnly, st.ASCIIOnly), DenyUsername: pick(f.denyUsername, e.DenyUsername, c.DenyUsername, st.DenyUsername),
			History: pick(history, e.History, c.History, st.History),
		}
	}
	if pg := s.Page; pg != nil && vault {
		e, c, st := pg.Effective, pg.Configured, pg.Stored
		kind := f.generatorKind
		if kind != core.GeneratorWords && kind != core.GeneratorChars {
			bad["generator_kind"] = true
		}
		words := num("generator_words", f.generatorWords, core.GeneratorMinWords, core.GeneratorMaxWords)
		length := num("generator_length", f.genLen, core.GeneratorMinLength, core.GeneratorMaxLength)
		if utf8.RuneCountInString(f.orgName) > core.OrgNameMaxLen || strings.ContainsAny(f.orgName, "\r\n") {
			bad["org_name"] = true
		}
		if utf8.RuneCountInString(f.support) > core.SupportMaxLen {
			bad["support_contacts"] = true
		}
		if f.terms != "" && !termsURL(f.terms) {
			bad["terms_url"] = true
		}
		up.Page = &core.UserPageOverride{
			Generator: core.GeneratorOverride{Kind: pick(kind, e.Generator.Kind, c.Generator.Kind, st.Generator.Kind),
				Words: pick(words, e.Generator.Words, c.Generator.Words, st.Generator.Words), Length: pick(length, e.Generator.Length, c.Generator.Length, st.Generator.Length)},
			OrgName:         pick(f.orgName, e.OrgName, c.OrgName, st.OrgName),
			SupportContacts: pick(f.support, e.SupportContacts, c.SupportContacts, st.SupportContacts),
			TermsURL:        pick(f.terms, e.TermsURL, c.TermsURL, st.TermsURL),
		}
	}
	if pr := s.Privacy; pr != nil && vault {
		up.Privacy = f.privacy(pr, num, bad)
	}
	return up, bad
}

// privacy turns the fields of personal data into the values the storage
// keeps. A number the form has no field for keeps its stored value: the
// request replaces the whole set.
func (f settingsForm) privacy(pr *core.PrivacySettings, num func(name, value string, minValue, maxValue int) int, bad map[string]bool) *core.PrivacyOverride {
	e, c, st := pr.Effective, pr.Configured, pr.Stored
	if !privacyText(f.controller, core.ControllerNameMaxLen) {
		bad[fieldController] = true
	}
	if !privacyText(f.contact, core.PrivacyContactMaxLen) {
		bad[fieldContact] = true
	}
	out := &core.PrivacyOverride{
		ControllerName: pick(f.controller, e.ControllerName, c.ControllerName, st.ControllerName),
		Contact:        pick(f.contact, e.Contact, c.Contact, st.Contact),
		Days:           map[string]int{},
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
	up, bad := form.update(s, p.Vault())
	if len(bad) > 0 {
		h.settingsPage(w, p, s, form, bad, http.StatusUnprocessableEntity)
		return
	}
	switch h.run(w, r, p, pathSettings, func() error {
		_, err := h.core.AdminSettingsPut(r.Context(), p.who, up)
		return err
	}) {
	case done:
		web.Redirect(w, withNotice(pathSettings, "saved"))
	case invalid:
		// The core refused a value the form let through.
		h.settingsPage(w, p, s, form, nil, http.StatusUnprocessableEntity)
	case answered:
	}
}

// termsURL reports an address the core takes for the terms of use: the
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
