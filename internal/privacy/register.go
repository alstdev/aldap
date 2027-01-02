package privacy

// This file: the register of processing (SPEC §27.7): a Markdown
// document built from the settings, and the mark of its last export that
// the compliance page compares with the settings in force.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"aldap/internal/country"
	"aldap/internal/store"
)

// keyRegisterExport keeps the last export of the register.
const keyRegisterExport = "register/export"

// Roles of the administrators of the console. RoleEmergency is the
// emergency administrator of the configuration of the server, with the
// rights of RoleAdmin.
const (
	RoleAdmin     = "admin"
	RoleOperator  = "operator"
	RoleViewer    = "viewer"
	RoleEmergency = "emergency"
)

// RegisterAdmin is an administrator of the console with the role.
type RegisterAdmin struct {
	Account string `json:"account"`
	Role    string `json:"role"`
}

// RegisterBasis is what the register takes besides the basis of the
// notice: the administrators of the console.
type RegisterBasis struct {
	Admins []RegisterAdmin
}

// RegisterExport is the last export of the register.
type RegisterExport struct {
	At time.Time `json:"at"`
	By string    `json:"by"`
	// Sum is the fingerprint of what the register was built from.
	Sum string `json:"sum"`
}

// registerInputs are what the register is built from; their fingerprint
// tells whether the register exported last is still current.
type registerInputs struct {
	Notice Inputs          `json:"notice"`
	Abroad Lang            `json:"abroad"`
	People int             `json:"people"`
	Copy   int             `json:"copy_available_days"`
	Breach int             `json:"breach_log_days"`
	Admins []RegisterAdmin `json:"admins"`
	// Inactivity: a rule of the lock for inactivity is in force.
	Inactivity bool `json:"inactivity,omitempty"`
	// SigninDays is the term of the sign-in history in days; 0: none kept.
	SigninDays int `json:"signin_history_days,omitempty"`
	// ValuesDays is the term of the log of values in days; 0: none kept.
	ValuesDays int `json:"change_values_days,omitempty"`
	// Grounds are the grounds of the transfers, in the order of the places
	// of the notice: only the register names them.
	Grounds []string `json:"grounds,omitempty"`
}

func (r *registerInputs) sum() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// registerInputsOf reads the settings in force.
func (s *Service) registerInputsOf(ctx context.Context, rb RegisterBasis) (registerInputs, error) {
	in, b, err := s.inputs(ctx)
	if err != nil {
		return registerInputs{}, err
	}
	t, err := s.Terms()
	if err != nil {
		return registerInputs{}, err
	}
	cur, err := s.current()
	if err != nil {
		return registerInputs{}, err
	}
	draft, err := s.draft(cur)
	if err != nil {
		return registerInputs{}, err
	}
	admins := slices.Clone(rb.Admins)
	slices.SortFunc(admins, func(a, b RegisterAdmin) int {
		return strings.Compare(strings.ToLower(a.Account), strings.ToLower(b.Account))
	})
	if admins == nil {
		admins = []RegisterAdmin{}
	}
	var grounds []string
	for i := range in.Places {
		grounds = append(grounds, in.Places[i].Basis)
	}
	return registerInputs{Notice: in, Grounds: grounds, Abroad: draft.Abroad, People: b.People, Copy: t.CopyAvailableDays,
		Breach: t.BreachLogDays, Admins: admins, Inactivity: b.InactivityLock, SigninDays: t.SigninHistoryDays,
		ValuesDays: t.ChangeValuesDays}, nil
}

// RegisterExported returns the last export of the register; nil before
// the first one.
func (s *Service) RegisterExported() (*RegisterExport, error) {
	raw, err := s.st.Get(store.BucketPrivacy, keyRegisterExport)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var e RegisterExport
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, fmt.Errorf("privacy: register: %w", store.ErrCorrupted)
	}
	return &e, nil
}

// ExportRegister builds the register in lang and records the export.
func (s *Service) ExportRegister(ctx context.Context, lang string, rb RegisterBasis, by string) ([]byte, error) {
	if !slices.Contains(Langs, lang) {
		return nil, fmt.Errorf("%w: language %q", ErrInvalid, lang)
	}
	in, err := s.registerInputsOf(ctx, rb)
	if err != nil {
		return nil, err
	}
	now := s.now()
	doc, err := renderRegister(lang, &in, now)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(RegisterExport{At: now.UTC().Truncate(time.Second), By: by, Sum: in.sum()})
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.st.Put(store.BucketPrivacy, keyRegisterExport, raw); err != nil {
		return nil, err
	}
	return doc, nil
}

// mdEscaper escapes the characters of a value that Markdown would read
// as markup.
var mdEscaper = strings.NewReplacer(
	`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`, "<", `\<`, ">", `\>`,
	"#", `\#`, "|", `\|`, "~", `\~`, "\r", " ", "\n", " ",
)

// md writes a value of a setting as Markdown text.
func md(s string) string { return mdEscaper.Replace(s) }

// mdBlock writes a text of the administrator: one paragraph per line.
func mdBlock(s string) string {
	var out []string
	for _, line := range strings.Split(strings.ReplaceAll(s, "\r\n", "\n"), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, md(line))
		}
	}
	return strings.Join(out, "\n\n")
}

// registerRecipients are the lines of the recipients of the register:
// the applications with their fields, then the external notification
// systems.
func registerRecipients(c *catalog, n *Inputs) []string {
	var out []string
	if len(n.Recipients) == 0 {
		out = append(out, c.t("notice.recipients_none"))
	}
	for _, r := range n.Recipients {
		labels := c.labels(r.Fields)
		for i := range labels {
			labels[i] = md(labels[i])
		}
		key := "register.recipient"
		if r.Disabled {
			key = "register.recipient_disabled"
		}
		out = append(out, c.t(key, "app", md(r.Name), "fields", strings.Join(labels, ", ")))
	}
	for _, name := range n.Notifiers {
		out = append(out, c.t("register.recipient_notifier", "name", md(name)))
	}
	for _, name := range n.InactivityNotifiers {
		out = append(out, c.t("register.recipient_inactivity", "name", md(name)))
	}
	for i := range n.Systems {
		out = append(out, c.system("register.recipient_system", &n.Systems[i], md))
	}
	for i := range n.Receivers {
		out = append(out, c.t("register.recipient_"+n.Receivers[i].Kind, "name", md(n.Receivers[i].Name)))
	}
	if n.hosted() {
		out = append(out, c.t("register.recipient_hosting"))
	}
	return out
}

// registerAbroad is the transfer abroad: the recipients outside the country
// of the law, then the text of the administrator.
func (c *catalog) registerAbroad(in *registerInputs) string {
	places, abroad := in.Notice.abroad(), mdBlock(in.Abroad.In(c.lang))
	head := "\n" + c.t("register.abroad")
	if len(places) == 0 && abroad == "" {
		return head + " " + c.t("notice.abroad_default") + "\n"
	}
	head += "\n\n"
	for i := range places {
		head += "- " + c.registerPlace(&places[i]) + "\n"
	}
	if len(places) > 0 && abroad != "" {
		head += "\n"
	}
	if abroad != "" {
		head += abroad + "\n"
	}
	return head
}

// registerPlace is the line of a recipient abroad, with the ground of the
// transfer.
func (c *catalog) registerPlace(p *Place) string {
	key := "register.place"
	if p.Basis != "" {
		key = "register.place_ground"
	}
	return c.t(key, "who", c.placeName(p, md), "country", md(country.Name(c.lang, p.Country)), "ground", md(p.Basis))
}

// registerPurposes are the texts of the purposes only some deployments
// have.
func registerPurposes(in *registerInputs) []string {
	var keys []string
	if in.Inactivity {
		keys = append(keys, "register.purpose_inactivity")
	}
	if in.SigninDays > 0 {
		keys = append(keys, "register.purpose_signin_history")
	}
	if in.ValuesDays > 0 {
		keys = append(keys, "register.purpose_change_values")
	}
	if in.Notice.ValueDays > 0 {
		keys = append(keys, "register.purpose_person_values")
	}
	if in.Notice.BrowserDays > 0 {
		keys = append(keys, "register.purpose_browsers")
	}
	if in.Notice.Approvals {
		keys = append(keys, "register.purpose_approvals")
	}
	return keys
}

// registerTerms lists how long what is kept.
func registerTerms(c *catalog, in *registerInputs) []string {
	n := &in.Notice
	var out []string
	item := func(s string) { out = append(out, s) }
	item(c.t("register.terms_access"))
	item(c.t(c.in(n.Mode, "register.terms_grace"), "period", c.period(n.GraceDays)))
	item(c.t("register.terms_anonymise", "period", c.period(n.AnonymiseAfterDays)))
	item(c.t("register.terms_copy", "period", c.period(in.Copy)))
	item(c.t("register.terms_log"))
	item(c.t("register.terms_breach", "period", c.period(in.Breach)))
	if in.SigninDays > 0 {
		item(c.t("register.terms_signin_history", "period", c.period(in.SigninDays)))
		item(c.t("register.terms_logins"))
	}
	if n.Names {
		item(c.t("register.terms_names", "period", c.period(n.GraceDays)))
	}
	if in.ValuesDays > 0 {
		item(c.t("register.terms_change_values", "period", c.period(in.ValuesDays)))
	}
	if n.ValueDays > 0 {
		item(c.t("register.terms_person_values", "period", c.period(n.ValueDays)))
	}
	if n.BrowserDays > 0 {
		item(c.t("register.terms_browsers", "period", c.period(n.BrowserDays)))
	}
	if n.Approvals {
		item(c.t("register.terms_approvals"))
	}
	if n.paired() {
		item(c.t("register.terms_systems"))
	}
	if n.BackupDays > 0 {
		item(c.t("register.terms_backup", "period", c.period(n.BackupDays)))
	}
	return out
}

// registerController names who processes the data, or what is not set.
func registerController(c *catalog, n *Inputs) []string {
	out := make([]string, 0, 3)
	for _, v := range []struct{ value, none, key, arg string }{
		{n.Controller, "register.controller_none", "register.controller_name", "controller"},
		{n.Address, "register.controller_address_none", "register.controller_address", "address"},
		{n.Contact, "register.contact_none", "register.contact", "contact"},
	} {
		if v.value == "" {
			out = append(out, c.t(v.none))
		} else {
			out = append(out, c.t(v.key, v.arg, md(v.value)))
		}
	}
	return out
}

// renderRegister writes the register as Markdown.
func renderRegister(lang string, in *registerInputs, now time.Time) ([]byte, error) {
	c, err := textsOf(lang)
	if err != nil {
		return nil, err
	}
	var b strings.Builder
	sec := func(key string) { b.WriteString("\n## " + c.t("register."+key) + "\n\n") }
	item := func(s string) { b.WriteString("- " + s + "\n") }
	n := &in.Notice

	b.WriteString("# " + c.t("register.title") + "\n\n")
	b.WriteString(c.t("register.made", "date", c.date(now)) + "\n")

	sec("controller")
	for _, s := range registerController(c, n) {
		item(s)
	}

	sec("purpose")
	b.WriteString(c.t("register.purpose_text", "controller", md(n.Controller)) + "\n")
	for _, key := range registerPurposes(in) {
		b.WriteString("\n" + c.t(key) + "\n")
	}

	sec("people")
	b.WriteString(c.t("register.people_"+n.Mode) + "\n")
	if in.People >= 0 {
		b.WriteString("\n" + c.t("register.people_count", "n", fmt.Sprint(in.People), "date", c.date(now)) + "\n")
	}

	sec("data")
	fields := c.fields(n)
	for i := range fields {
		fields[i] = md(fields[i])
	}
	b.WriteString(upperFirst(c.t(c.in(n.Mode, "notice.data_text"), "fields", strings.Join(fields, ", "), "own", c.t(c.in(n.Mode, "notice.data_own")))) + "\n")
	b.WriteString("\n" + c.t("register.data_admin") + "\n\n" + c.t("register.data_acks") + "\n")
	if n.EventDays > 0 {
		b.WriteString("\n" + c.t("register.data_events") + "\n")
	}
	if n.BrowserDays > 0 {
		b.WriteString("\n" + c.t("register.data_browsers") + "\n")
	}
	if n.Approvals {
		b.WriteString("\n" + c.t("register.data_approvals") + "\n")
	}
	if n.paired() {
		b.WriteString("\n" + c.t("register.data_systems") + "\n")
	}
	source := "notice.source_vault"
	if n.Mode == ModeStandalone {
		source = "notice.source_standalone"
	}
	b.WriteString("\n" + c.t("register.source", "source", c.t(source)) + "\n")

	sec("recipients")
	for _, s := range registerRecipients(c, n) {
		item(s)
	}
	b.WriteString(c.registerAbroad(in))

	sec("terms")
	for _, s := range registerTerms(c, in) {
		item(s)
	}

	sec("log")
	for _, k := range []string{"log_what", "log_how", "log_who", "log_term", "log_person"} {
		item(c.t("register." + k))
	}

	sec("admins")
	if len(in.Admins) == 0 {
		item(c.t("register.admins_none"))
	}
	for _, a := range in.Admins {
		item(c.t("register.admin", "account", md(a.Account), "role", c.t("register.role."+roleKey(a.Role))))
	}
	b.WriteString("\n" + c.t("register.admins_note") + "\n")

	sec("security")
	for _, k := range []string{"sec_store", "sec_passwords", "sec_console", "sec_roles", "sec_signin", "sec_exports", "sec_erase"} {
		item(c.t(c.in(n.Mode, "register."+k)))
	}
	b.WriteString("\n" + c.t("register.sec_org") + "\n")
	return []byte(b.String()), nil
}

// roleKey names a role in the texts; an unknown role is the lowest.
func roleKey(role string) string {
	switch role {
	case RoleAdmin, RoleOperator, RoleEmergency:
		return role
	}
	return RoleViewer
}
