package vault

// This file: the settings of the user page an administrator may change
// in the panel (SPEC §18.6, §21.3, §22.1): the password generator, the
// name of the organization, the support contacts, the address of the
// terms of use, the look, the name of the password of the directory and
// the hint under the user name. Like the policy they start from the
// configuration; a value kept in the store takes precedence.

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/config"
	"aldap/internal/store"
)

// Kinds of the password generator (SPEC §18.6).
const (
	GeneratorWords = "words"
	GeneratorChars = "chars"
)

// Bounds of the page settings.
const (
	MinGeneratorWords  = 3
	MaxGeneratorWords  = 8
	MinGeneratorLength = 8
	MaxGeneratorLength = 128
	// MaxOrgName and MaxSupportContacts bound the texts in characters.
	MaxOrgName         = 128
	MaxSupportContacts = 512
)

// Generator holds the starting values of the password generator of the
// user page. The generator itself runs in the browser.
type Generator struct {
	// Kind is the kind offered first: words or chars.
	Kind string `json:"kind"`
	// Words is the number of words of a words password.
	Words int `json:"words"`
	// Length is the number of characters of a chars password.
	Length int `json:"length"`
}

// Page holds the settings of the user page.
type Page struct {
	Generator       Generator `json:"generator"`
	OrgName         string    `json:"org_name"`
	SupportContacts string    `json:"support_contacts"`
	// TermsURL is the address of the terms of use; empty = no link.
	TermsURL string `json:"terms_url"`
	// SubtitleUK and SubtitleEN are the line under the name of the
	// organization in the header of the user page (empty: the line of
	// the mode).
	SubtitleUK string `json:"subtitle_uk"`
	SubtitleEN string `json:"subtitle_en"`
	// Password is which password opens the page (SPEC §35.7):
	// config.PortalPasswordAldap or config.PortalPasswordDirectory; ""
	// where there is no choice (outside vault mode).
	Password string `json:"password,omitempty"`
	// Style, Color and Background are the look of the page (SPEC §40.3):
	// config.PortalStyles, PortalColors and PortalBackgrounds.
	Style      string `json:"style"`
	Color      string `json:"color"`
	Background string `json:"background"`
	// DirectoryPasswordName is what people call the password of the
	// directory (SPEC §40.4): one of config.PortalPasswordNames; "" where
	// there is no such password (standalone).
	DirectoryPasswordName string `json:"directory_password_name,omitempty"`
	// UsernameHint is the hint under the user name (SPEC §40.5): one of
	// config.PortalUsernameHints; UsernameHintUK and UsernameHintEN are its
	// own text, set only with config.UsernameHintCustom.
	UsernameHint   string `json:"username_hint"`
	UsernameHintUK string `json:"username_hint_uk"`
	UsernameHintEN string `json:"username_hint_en"`
	// Install offers a signed-in person to install the page as an
	// application (SPEC §41.5).
	Install bool `json:"install"`
}

// GeneratorOverride holds the generator values kept in the store.
type GeneratorOverride struct {
	Kind   *string `json:"kind,omitempty"`
	Words  *int    `json:"words,omitempty"`
	Length *int    `json:"length,omitempty"`
}

// PageOverride holds the page settings kept in the store; a nil field
// leaves the value of the configuration.
type PageOverride struct {
	Generator       GeneratorOverride `json:"generator"`
	OrgName         *string           `json:"org_name,omitempty"`
	SupportContacts *string           `json:"support_contacts,omitempty"`
	// TermsURL set to "" removes the link the configuration has.
	TermsURL *string `json:"terms_url,omitempty"`
	// SubtitleUK and SubtitleEN are the subtitle of the header; empty:
	// the line of the mode.
	SubtitleUK *string `json:"subtitle_uk,omitempty"`
	SubtitleEN *string `json:"subtitle_en,omitempty"`
	// Password is which password opens the page.
	Password *string `json:"password,omitempty"`
	// Style, Color and Background are the look of the page.
	Style      *string `json:"style,omitempty"`
	Color      *string `json:"color,omitempty"`
	Background *string `json:"background,omitempty"`
	// DirectoryPasswordName names the password of the directory.
	DirectoryPasswordName *string `json:"directory_password_name,omitempty"`
	// UsernameHint, UsernameHintUK and UsernameHintEN are the hint under
	// the user name.
	UsernameHint   *string `json:"username_hint,omitempty"`
	UsernameHintUK *string `json:"username_hint_uk,omitempty"`
	UsernameHintEN *string `json:"username_hint_en,omitempty"`
	// Install offers to install the page as an application.
	Install *bool `json:"install,omitempty"`
}

// pageText reports why s cannot be shown on the page: too long, not
// UTF-8, or a control character (a line break is one unless multiline).
func pageText(key, s string, limit int, multiline bool) error {
	if !utf8.ValidString(s) {
		return fmt.Errorf("%s must be valid UTF-8", key)
	}
	if utf8.RuneCountInString(s) > limit {
		return fmt.Errorf("%s must be at most %d characters", key, limit)
	}
	for _, r := range s {
		if unicode.IsControl(r) && (!multiline || r != '\n') {
			return fmt.Errorf("%s must not contain control characters", key)
		}
	}
	return nil
}

// check adds the errors of the set values to out, one per value.
func (o GeneratorOverride) check(out map[string]error) {
	if k := o.Kind; k != nil && *k != GeneratorWords && *k != GeneratorChars {
		out["generator.kind"] = fmt.Errorf("generator.kind must be %s or %s", GeneratorWords, GeneratorChars)
	}
	if n := o.Words; n != nil && (*n < MinGeneratorWords || *n > MaxGeneratorWords) {
		out["generator.words"] = fmt.Errorf("generator.words must be %d-%d", MinGeneratorWords, MaxGeneratorWords)
	}
	if n := o.Length; n != nil && (*n < MinGeneratorLength || *n > MaxGeneratorLength) {
		out["generator.length"] = fmt.Errorf("generator.length must be %d-%d", MinGeneratorLength, MaxGeneratorLength)
	}
}

// check returns the errors of the set values, one per value.
func (o PageOverride) check() map[string]error {
	out := map[string]error{}
	o.Generator.check(out)
	if p := o.Password; p != nil && *p != config.PortalPasswordAldap && *p != config.PortalPasswordDirectory {
		out["password"] = fmt.Errorf("password must be %s or %s", config.PortalPasswordAldap, config.PortalPasswordDirectory)
	}
	for _, c := range []struct {
		key    string
		value  *string
		values []string
	}{{"style", o.Style, config.PortalStyles}, {"color", o.Color, config.PortalColors}, {"background", o.Background, config.PortalBackgrounds},
		{"directory_password_name", o.DirectoryPasswordName, config.PortalPasswordNames}, {"username_hint", o.UsernameHint, config.PortalUsernameHints}} {
		if c.value != nil && !slices.Contains(c.values, *c.value) {
			out[c.key] = fmt.Errorf("%s must be one of %s", c.key, strings.Join(c.values, ", "))
		}
	}
	if t := o.OrgName; t != nil {
		if err := pageText("org_name", *t, MaxOrgName, false); err != nil {
			out["org_name"] = err
		}
	}
	if t := o.SupportContacts; t != nil {
		if err := pageText("support_contacts", *t, MaxSupportContacts, true); err != nil {
			out["support_contacts"] = err
		}
	}
	if t := o.TermsURL; t != nil && *t != "" {
		if err := config.CheckTermsURL(*t); err != nil {
			out["terms_url"] = fmt.Errorf("terms_url %w", err)
		}
	}
	for key, t := range map[string]*string{"username_hint_uk": o.UsernameHintUK, "username_hint_en": o.UsernameHintEN} {
		if t != nil {
			if err := config.CheckUsernameHintText(*t); err != nil {
				out[key] = fmt.Errorf("%s %w", key, err)
			}
		}
	}
	for key, t := range map[string]*string{"subtitle_uk": o.SubtitleUK, "subtitle_en": o.SubtitleEN} {
		if t != nil {
			if err := pageText(key, *t, MaxOrgName, false); err != nil {
				out[key] = err
			}
		}
	}
	return out
}

// Validate checks the set values against their bounds.
func (o PageOverride) Validate() error {
	bad := o.check()
	// A fixed order keeps the message the same from call to call.
	for _, k := range []string{"generator.kind", "generator.words", "generator.length", "org_name", "support_contacts", "terms_url", "subtitle_uk", "subtitle_en", "password", "style", "color", "background",
		"directory_password_name", "username_hint", "username_hint_uk", "username_hint_en"} {
		if err := bad[k]; err != nil {
			return err
		}
	}
	return nil
}

// valid returns o without the values outside their bounds.
func (o PageOverride) valid() PageOverride {
	bad := o.check()
	if bad["generator.kind"] != nil {
		o.Generator.Kind = nil
	}
	if bad["generator.words"] != nil {
		o.Generator.Words = nil
	}
	if bad["generator.length"] != nil {
		o.Generator.Length = nil
	}
	if bad["org_name"] != nil {
		o.OrgName = nil
	}
	if bad["support_contacts"] != nil {
		o.SupportContacts = nil
	}
	if bad["terms_url"] != nil {
		o.TermsURL = nil
	}
	if bad["subtitle_uk"] != nil {
		o.SubtitleUK = nil
	}
	if bad["subtitle_en"] != nil {
		o.SubtitleEN = nil
	}
	if bad["password"] != nil {
		o.Password = nil
	}
	if bad["style"] != nil {
		o.Style = nil
	}
	if bad["color"] != nil {
		o.Color = nil
	}
	if bad["background"] != nil {
		o.Background = nil
	}
	if bad["directory_password_name"] != nil {
		o.DirectoryPasswordName = nil
	}
	if bad["username_hint"] != nil {
		o.UsernameHint = nil
	}
	if bad["username_hint_uk"] != nil {
		o.UsernameHintUK = nil
	}
	if bad["username_hint_en"] != nil {
		o.UsernameHintEN = nil
	}
	return o
}

// Apply returns base with the set values of o. The password of a page
// without that choice stays "".
func (o PageOverride) Apply(base Page) Page {
	if v := o.Generator.Kind; v != nil {
		base.Generator.Kind = *v
	}
	if v := o.Generator.Words; v != nil {
		base.Generator.Words = *v
	}
	if v := o.Generator.Length; v != nil {
		base.Generator.Length = *v
	}
	if v := o.OrgName; v != nil {
		base.OrgName = *v
	}
	if v := o.SupportContacts; v != nil {
		base.SupportContacts = *v
	}
	if v := o.TermsURL; v != nil {
		base.TermsURL = *v
	}
	if v := o.SubtitleUK; v != nil {
		base.SubtitleUK = *v
	}
	if v := o.SubtitleEN; v != nil {
		base.SubtitleEN = *v
	}
	if v := o.Password; v != nil && base.Password != "" {
		base.Password = *v
	}
	if v := o.Style; v != nil {
		base.Style = *v
	}
	if v := o.Color; v != nil {
		base.Color = *v
	}
	if v := o.Background; v != nil {
		base.Background = *v
	}
	if v := o.DirectoryPasswordName; v != nil && base.DirectoryPasswordName != "" {
		base.DirectoryPasswordName = *v
	}
	if v := o.Install; v != nil {
		base.Install = *v
	}
	return o.applyHint(base)
}

// applyHint puts the hint under the user name on top of base. A text shows
// only with config.UsernameHintCustom. An own hint without a text in one of
// the languages (the file the other part came from has changed) gives way
// to the hint that names nobody's sign-in.
func (o PageOverride) applyHint(base Page) Page {
	if v := o.UsernameHint; v != nil {
		base.UsernameHint = *v
	}
	if v := o.UsernameHintUK; v != nil {
		base.UsernameHintUK = *v
	}
	if v := o.UsernameHintEN; v != nil {
		base.UsernameHintEN = *v
	}
	if base.UsernameHint == config.UsernameHintCustom && (base.UsernameHintUK == "" || base.UsernameHintEN == "") {
		base.UsernameHint = config.UsernameHintSupport
	}
	if base.UsernameHint != config.UsernameHintCustom {
		base.UsernameHintUK, base.UsernameHintEN = "", ""
	}
	return base
}

// CheckHint checks the hint under the user name o makes of base: an own
// hint has a text in both languages, and a text kept in the store belongs
// to an own hint.
func (o PageOverride) CheckHint(base Page) error {
	hint, uk, en := base.UsernameHint, base.UsernameHintUK, base.UsernameHintEN
	if o.UsernameHint != nil {
		hint = *o.UsernameHint
	}
	if o.UsernameHintUK != nil {
		uk = *o.UsernameHintUK
	}
	if o.UsernameHintEN != nil {
		en = *o.UsernameHintEN
	}
	switch {
	case hint == config.UsernameHintCustom && (uk == "" || en == ""):
		return errors.New("username_hint = custom needs username_hint_text.uk and username_hint_text.en")
	case hint != config.UsernameHintCustom && (o.UsernameHintUK != nil || o.UsernameHintEN != nil):
		return errors.New("username_hint_text needs username_hint = custom")
	}
	return nil
}

// Only returns o with the values of the groups that apply: the generator
// and the page of the portal (SPEC §32.11).
func (o PageOverride) Only(generator, portal bool) PageOverride {
	var out PageOverride
	if generator {
		out.Generator = o.Generator
	}
	if portal {
		out.OrgName, out.SupportContacts, out.TermsURL, out.SubtitleUK, out.SubtitleEN = o.OrgName, o.SupportContacts, o.TermsURL, o.SubtitleUK, o.SubtitleEN
		out.Password, out.Style, out.Color, out.Background = o.Password, o.Style, o.Color, o.Background
		out.DirectoryPasswordName, out.UsernameHint, out.UsernameHintUK, out.UsernameHintEN = o.DirectoryPasswordName, o.UsernameHint, o.UsernameHintUK, o.UsernameHintEN
		out.Install = o.Install
	}
	return out
}

// GeneratorSet reports set values of the password generator.
func (o PageOverride) GeneratorSet() bool {
	return o.Generator.Kind != nil || o.Generator.Words != nil || o.Generator.Length != nil
}

// PortalSet reports set values of the page of the portal.
func (o PageOverride) PortalSet() bool {
	return o.OrgName != nil || o.SupportContacts != nil || o.TermsURL != nil || o.SubtitleUK != nil || o.SubtitleEN != nil || o.Password != nil ||
		o.Style != nil || o.Color != nil || o.Background != nil ||
		o.DirectoryPasswordName != nil || o.UsernameHint != nil || o.UsernameHintUK != nil || o.UsernameHintEN != nil ||
		o.Install != nil
}

// Empty reports an override that changes nothing.
func (o PageOverride) Empty() bool {
	return !o.GeneratorSet() && !o.PortalSet()
}

// Page returns the page settings in force: the configuration with the
// values of the store on top.
func (v *Vault) Page() (Page, error) {
	s, err := v.loaded()
	if err != nil {
		return Page{}, err
	}
	c := v.config()
	return s.page.Only(c.Applies.Generator, c.Applies.Portal).Apply(c.Page), nil
}

// PageOverride returns the page settings kept in the store.
func (v *Vault) PageOverride() (PageOverride, error) {
	s, err := v.loaded()
	if err != nil {
		return PageOverride{}, err
	}
	return s.page, nil
}

// SetPageOverride replaces the page settings kept in the store. An empty
// override is a reset.
func (v *Vault) SetPageOverride(o PageOverride) error {
	if o.Empty() {
		return v.ResetPage()
	}
	if err := o.Validate(); err != nil {
		return err
	}
	raw, err := json.Marshal(o) //nolint:gosec // G117: Password names which password opens the page (aldap, directory), it is no password
	if err != nil {
		return err
	}
	if err := v.st.Put(store.BucketSettings, settingPage, raw); err != nil {
		return err
	}
	v.forget()
	return nil
}

// ResetPage removes the page settings kept in the store: the
// configuration applies again.
func (v *Vault) ResetPage() error {
	return v.resetSetting(settingPage)
}
