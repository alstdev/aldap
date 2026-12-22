package main

// This file: aldapctl settings, the values of the Settings page of the
// admin console kept in the store (/v1/settings, SPEC §29.9). The keys are
// the names settings_changed gives, the same for both clients.

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"aldap/internal/config"
	"aldap/internal/vault"
)

// settingsView mirrors api.Settings: the stored parts are the vault and
// privacy types themselves, so a change never drops a stored value.
type settingsView struct {
	Mode   string `json:"mode"`
	Policy *struct {
		Effective  vault.Policy           `json:"effective"`
		Stored     vault.PolicyOverride   `json:"stored"`
		Warnings   []string               `json:"warnings"`
		Breached   breachedSettingsView   `json:"breached"`
		Age        ageSettingsView        `json:"age"`
		Inactivity inactivitySettingsView `json:"inactivity"`
	} `json:"policy,omitempty"`
	Link struct {
		StoredS    *int64 `json:"stored_s"`
		EffectiveS int64  `json:"effective_s"`
		MinS       int64  `json:"min_s"`
		MaxS       int64  `json:"max_s"`
	} `json:"link"`
	Page *struct {
		Effective vault.Page         `json:"effective"`
		Stored    vault.PageOverride `json:"stored"`
	} `json:"page,omitempty"`
	Privacy *privacySettingsView `json:"privacy,omitempty"`
}

// settingsRequest mirrors api.SettingsRequest: the full set of stored
// values; an absent value goes back to the configuration.
type settingsRequest struct {
	Policy   *vault.PolicyOverride `json:"policy"`
	LinkTTLS *int64                `json:"link_ttl_s"`
	Page     *vault.PageOverride   `json:"page"`
	Privacy  *privacyStored        `json:"privacy"`
}

func (c *client) Settings(ctx context.Context) (settingsView, error) {
	var v settingsView
	return v, c.getJSON(ctx, "/v1/settings", &v)
}

func (c *client) SetSettings(ctx context.Context, r settingsRequest) (settingsView, error) {
	var v settingsView
	return v, c.sendJSON(ctx, http.MethodPut, "/v1/settings", r, &v)
}

// settingRow is one key with the value in force and where it comes from.
type settingRow struct {
	key, value, rng string
	stored          bool
}

// Prefixes and names of the keys (cmd/aldap names the same keys in
// settings_changed).
const (
	setPolicy  = "vault.policy."
	setLinkTTL = "vault.link.ttl"
	setGen     = "vault.generator."
	setPortal  = "web.portal."
	setPrivacy = "privacy."

	setPagePassword = config.KeyPortalPassword
)

// pagePasswordRisk is shown before the user page is set to the password of
// the directory (SPEC §35.7).
const pagePasswordRisk = "warning: with web.portal.password = \"directory\" whoever knows the directory password of a person without an own password and has the person's 2FA can create an application password in that person's name\n"

// policyFields are the keys of the password policy in the order of the
// console.
var policyFields = []string{"min_length", "max_length", "require_upper", "require_lower", "require_digit", "require_symbol", "ascii_only", "deny_username", "history"}

// policyInt and policyBool give the stored value of a policy key and the
// value in force.
func policyInt(o *vault.PolicyOverride, p *vault.Policy, key string) (**int, int) {
	switch key {
	case "min_length":
		return &o.MinLength, p.MinLength
	case "max_length":
		return &o.MaxLength, p.MaxLength
	case "history":
		return &o.History, p.History
	}
	return nil, 0
}

func policyBool(o *vault.PolicyOverride, p *vault.Policy, key string) (**bool, bool) {
	switch key {
	case "require_upper":
		return &o.RequireUpper, p.RequireUpper
	case "require_lower":
		return &o.RequireLower, p.RequireLower
	case "require_digit":
		return &o.RequireDigit, p.RequireDigit
	case "require_symbol":
		return &o.RequireSymbol, p.RequireSymbol
	case "ascii_only":
		return &o.ASCIIOnly, p.ASCIIOnly
	case "deny_username":
		return &o.DenyUsername, p.DenyUsername
	}
	return nil, false
}

// pageText gives the stored value of a text key of the page and the value
// in force.
func pageText(o *vault.PageOverride, p *vault.Page, key string) (**string, string) {
	switch key {
	case setGen + "kind":
		return &o.Generator.Kind, p.Generator.Kind
	case setPagePassword:
		return &o.Password, p.Password
	case setPortal + "org_name":
		return &o.OrgName, p.OrgName
	case setPortal + "subtitle.uk":
		return &o.SubtitleUK, p.SubtitleUK
	case setPortal + "subtitle.en":
		return &o.SubtitleEN, p.SubtitleEN
	case setPortal + "support_contacts":
		return &o.SupportContacts, p.SupportContacts
	case setPortal + "terms_url":
		return &o.TermsURL, p.TermsURL
	case setPortal + "style":
		return &o.Style, p.Style
	case setPortal + "color":
		return &o.Color, p.Color
	case setPortal + "background":
		return &o.Background, p.Background
	}
	return nil, ""
}

func pageInt(o *vault.PageOverride, p *vault.Page, key string) (**int, int) {
	switch key {
	case setGen + "words":
		return &o.Generator.Words, p.Generator.Words
	case setGen + "length":
		return &o.Generator.Length, p.Generator.Length
	}
	return nil, 0
}

var pageKeys = []string{setGen + "kind", setGen + "words", setGen + "length", setPagePassword,
	setPortal + "org_name", setPortal + "subtitle.uk", setPortal + "subtitle.en", setPortal + "support_contacts", setPortal + "terms_url",
	setPortal + "style", setPortal + "color", setPortal + "background"}

// rows lists the keys of the settings in force.
func (v settingsView) rows() []settingRow {
	var out []settingRow
	if p := v.Policy; p != nil {
		for _, k := range policyFields {
			if ptr, eff := policyInt(&p.Stored, &p.Effective, k); ptr != nil {
				out = append(out, settingRow{key: setPolicy + k, value: strconv.Itoa(eff), stored: *ptr != nil})
				continue
			}
			ptr, eff := policyBool(&p.Stored, &p.Effective, k)
			out = append(out, settingRow{key: setPolicy + k, value: strconv.FormatBool(eff), stored: *ptr != nil})
		}
		out = append(out, v.breachedRows()...)
		out = append(out, v.onSignInRows()...)
		out = append(out, v.ageRows()...)
		out = append(out, v.inactiveRows()...)
	}
	out = append(out, settingRow{key: setLinkTTL, value: ttlText(v.Link.EffectiveS), stored: v.Link.StoredS != nil,
		rng: ttlText(v.Link.MinS) + "-" + ttlText(v.Link.MaxS)})
	if p := v.Page; p != nil {
		for _, k := range pageKeys {
			if v.Policy == nil && strings.HasPrefix(k, setGen) {
				continue // no own passwords, so nothing to generate
			}
			if ptr, eff := pageInt(&p.Stored, &p.Effective, k); ptr != nil {
				out = append(out, settingRow{key: k, value: strconv.Itoa(eff), stored: *ptr != nil})
				continue
			}
			ptr, eff := pageText(&p.Stored, &p.Effective, k)
			if k == setPagePassword && eff == "" {
				continue // no choice in this mode
			}
			out = append(out, settingRow{key: k, value: dash(oneLine(eff)), stored: *ptr != nil})
		}
	}
	if p := v.Privacy; p != nil {
		out = append(out,
			settingRow{key: setPrivacy + "controller_name", value: dash(p.Effective.ControllerName), stored: p.Stored.ControllerName != nil},
			settingRow{key: setPrivacy + "contact", value: dash(p.Effective.Contact), stored: p.Stored.Contact != nil})
		for _, r := range p.Ranges {
			_, stored := p.Stored.Days[r.Key]
			out = append(out, settingRow{key: setPrivacy + r.Key, value: strconv.Itoa(p.Effective.Days[r.Key]), stored: stored,
				rng: fmt.Sprintf("%d-%d", r.Min, r.Max)})
		}
	}
	return out
}

// ttlText writes seconds as a duration.
func ttlText(s int64) string { return (time.Duration(s) * time.Second).String() }

func writeSettings(w io.Writer, v settingsView) {
	t := table(w)
	fmt.Fprintln(t, "KEY\tIN FORCE\tFROM\tRANGE")
	for _, r := range v.rows() {
		fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", r.key, r.value, yesNo(r.stored, "store", "configuration"), dash(r.rng))
	}
	_ = t.Flush() //nolint:errcheck // terminal output
	if v.Policy == nil {
		return
	}
	if rest := writeAgeWarnings(w, v.Policy.Warnings); len(rest) > 0 {
		fmt.Fprintf(w, "outside the recommended bounds: %s\n", strings.Join(rest, ", "))
	}
}

func cmdSettings(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	v, err := c.Settings(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(v)
	}
	writeSettings(s.out(), v)
	return nil
}

// request is the stored set of v: the start of a change.
func (v settingsView) request() settingsRequest {
	var r settingsRequest
	if v.Policy != nil && !v.Policy.Stored.Empty() {
		p := v.Policy.Stored
		r.Policy = &p
	}
	r.LinkTTLS = v.Link.StoredS
	if v.Page != nil && !v.Page.Stored.Empty() {
		p := v.Page.Stored
		r.Page = &p
	}
	if v.Privacy != nil {
		p := v.Privacy.Stored
		p.Days = map[string]int{}
		for k, n := range v.Privacy.Stored.Days {
			p.Days[k] = n
		}
		r.Privacy = &p
	}
	return r
}

// apply sets one key of r; an empty value goes back to the configuration.
// The server checks the values, as for the console.
func (v settingsView) apply(r *settingsRequest, key, value string) error {
	num := func() (*int, error) {
		if value == "" {
			return nil, nil
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return nil, usagef("--set %s: a whole number is expected", key)
		}
		return &n, nil
	}
	switch {
	case key == setLinkTTL:
		if value == "" {
			r.LinkTTLS = nil
			return nil
		}
		d, err := time.ParseDuration(value)
		if err != nil {
			return usagef("--set %s: a duration such as 24h is expected", key)
		}
		n := int64(d / time.Second)
		r.LinkTTLS = &n
	case strings.HasPrefix(key, setPolicy) && slices.Contains(policyFields, strings.TrimPrefix(key, setPolicy)):
		if r.Policy == nil {
			r.Policy = &vault.PolicyOverride{}
		}
		k := strings.TrimPrefix(key, setPolicy)
		if ptr, _ := policyInt(r.Policy, &vault.Policy{}, k); ptr != nil {
			n, err := num()
			if err != nil {
				return err
			}
			*ptr = n
			return nil
		}
		ptr, _ := policyBool(r.Policy, &vault.Policy{}, k)
		*ptr = nil
		if value != "" {
			b, err := strconv.ParseBool(value)
			if err != nil {
				return usagef("--set %s: true or false is expected", key)
			}
			*ptr = &b
		}
	case slices.Contains(pageKeys, key):
		if r.Page == nil {
			r.Page = &vault.PageOverride{}
		}
		if ptr, _ := pageInt(r.Page, &vault.Page{}, key); ptr != nil {
			n, err := num()
			if err != nil {
				return err
			}
			*ptr = n
			return nil
		}
		ptr, _ := pageText(r.Page, &vault.Page{}, key)
		*ptr = nil
		if value != "" {
			*ptr = &value
		}
	case strings.HasPrefix(key, setPrivacy) && v.Privacy != nil:
		return v.applyPrivacy(r, strings.TrimPrefix(key, setPrivacy), value)
	default:
		return usagef("--set %s: not a key of aldapctl settings", key)
	}
	return nil
}

func (v settingsView) applyPrivacy(r *settingsRequest, key, value string) error {
	switch {
	case key == "controller_name" || key == "contact":
		var p *string
		if value != "" {
			p = &value
		}
		if key == "contact" {
			r.Privacy.Contact = p
		} else {
			r.Privacy.ControllerName = p
		}
	case slices.ContainsFunc(v.Privacy.Ranges, func(x privacyRange) bool { return x.Key == key }):
		if value == "" {
			delete(r.Privacy.Days, key)
			return nil
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return usagef("--set %s%s: a whole number is expected", setPrivacy, key)
		}
		r.Privacy.Days[key] = n
	default:
		return usagef("--set %s%s: not a key of aldapctl settings", setPrivacy, key)
	}
	return nil
}

// dropEmpty leaves out the groups without a value.
func (r *settingsRequest) dropEmpty() {
	if r.Policy != nil && r.Policy.Empty() {
		r.Policy = nil
	}
	if r.Page != nil && r.Page.Empty() {
		r.Page = nil
	}
}

// asksDirectoryPassword reports whether the request opens the user page
// with the password of the directory (SPEC §35.7).
func asksDirectoryPassword(r *settingsRequest) bool {
	return r.Page != nil && r.Page.Password != nil && *r.Page.Password == config.PortalPasswordDirectory
}

// cmdSettingsSet changes the values kept in the store: --set KEY=VALUE,
// an empty value goes back to the configuration. The request is the full
// stored set, as the console sends it.
func cmdSettingsSet(s *session, _ []string) error {
	if len(s.o.setList) == 0 {
		return usagef("settings set: give at least one --set KEY=VALUE")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	cur, err := c.Settings(s.ctx())
	if err != nil {
		return err
	}
	want := cur.request()
	var keys []string
	var links breachedLinks
	for _, kv := range s.o.setList {
		key, value, ok := strings.Cut(kv, "=")
		key = strings.TrimSpace(key)
		if !ok || key == "" {
			return usagef("--set %q: expected KEY=VALUE", kv)
		}
		switch {
		case key == setOnSignIn:
			err = cur.applyOnSignIn(&want, key, value)
		case strings.HasPrefix(key, setBreached):
			err = cur.applyBreached(&want, &links, key, value)
		case slices.Contains(ageKeys, key):
			err = cur.applyAge(&want, key, value)
		case slices.Contains(inactiveKeys, key):
			err = cur.applyInactive(&want, key, value)
		default:
			err = cur.apply(&want, key, value)
		}
		if err != nil {
			return err
		}
		if !slices.Contains(keys, key) {
			keys = append(keys, key)
		}
	}
	if err := links.into(&want, cur); err != nil {
		return err
	}
	want.dropEmpty()
	if slices.Contains(keys, setPagePassword) && asksDirectoryPassword(&want) {
		fmt.Fprint(s.app.stderr, pagePasswordRisk)
	}
	if err := s.confirm("change " + strings.Join(keys, ", ") + " in the store"); err != nil {
		return err
	}
	v, err := c.SetSettings(s.ctx(), want)
	if err != nil {
		return err
	}
	writeSettings(s.out(), v)
	return nil
}
