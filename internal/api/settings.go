package api

// This file: /v1/settings, the values of the Settings page of the admin
// console kept in the store, for aldapctl settings (SPEC §29.9). The
// console reads and changes the same set through the web API.

import (
	"errors"
	"net/http"

	"aldap/internal/events"
	"aldap/internal/privacy"
	"aldap/internal/vault"
)

// SettingsPanel serves /v1/settings: the controller of the console
// implements it, so both clients run the same checks.
type SettingsPanel interface {
	// Settings returns the settings with where each value comes from.
	Settings() (Settings, error)
	// SetSettings replaces the values kept in the store (an absent value
	// goes back to the configuration) and names the changed keys.
	// Everything is checked before anything is written; a change in a
	// group the configuration does not let the console change is
	// ErrNotAllowed.
	SetSettings(req SettingsRequest, by, ip string) (Settings, []string, error)
}

// Settings are the values the panel may change; they are kept in the
// store and take precedence over the configuration.
type Settings struct {
	Mode string `json:"mode"`
	// Editable names the groups of settings in which the console and
	// aldapctl may change at least one key (SPEC §32.11).
	Editable []string `json:"editable"`
	// Closed names the keys of the groups they may not change and what gives
	// each its value: file, environment, or "" while console_read_only
	// forbids every change. A stored value of such a key is kept but does
	// not apply.
	Closed map[string]string `json:"closed,omitempty"`
	// Policy is the password policy (vault only).
	Policy *PolicySettings `json:"policy,omitempty"`
	Link   LinkSettings    `json:"link"`
	// Page holds the settings of the user page; nil without the page. In
	// proxy mode the password generator in it has no effect.
	Page *PageSettings `json:"page,omitempty"`
	// NTHash describes the NT hashes (vault only, SPEC §26.5); they are
	// set in the configuration file.
	NTHash *NTHashSettings `json:"nt_hash,omitempty"`
	// Privacy holds the settings of personal data (SPEC §27); nil
	// without the section.
	Privacy *PrivacySettings `json:"privacy,omitempty"`
	// Origins says where the value in force of each key of the groups
	// comes from (SPEC §33.10): console for a saved value that applies, else
	// file or environment; a key that is not in
	// it has its default.
	Origins map[string]string `json:"origins,omitempty"`
}

// NTHashSettings is the state of [vault.nt_hash]; never a hash.
type NTHashSettings struct {
	Enabled bool `json:"enabled"`
	// Group holds the accounts that get an NT hash.
	Group string `json:"group,omitempty"`
	// Accounts counts the accounts with an NT hash.
	Accounts int `json:"accounts"`
}

// PageSettings are the settings of the user page with where each value
// comes from: the password generator, the name of the organization and
// the support contacts.
type PageSettings struct {
	Configured vault.Page         `json:"configured"`
	Stored     vault.PageOverride `json:"stored"`
	Effective  vault.Page         `json:"effective"`
}

// PolicySettings is the password policy with where each value comes from.
type PolicySettings struct {
	Configured vault.Policy         `json:"configured"`
	Stored     vault.PolicyOverride `json:"stored"`
	Effective  vault.Policy         `json:"effective"`
	// Warnings name the values in force outside the recommended bounds.
	Warnings []string `json:"warnings"`
	// Breached are the lists of breached passwords by link (SPEC §31.8).
	Breached BreachedSettings `json:"breached"`
	// Age is the age of passwords (SPEC §31.9).
	Age AgeSettings `json:"age"`
	// Inactivity is the lock for inactivity (SPEC §34).
	Inactivity InactivitySettings `json:"inactivity"`
	// Words are the words of the organization a password must not contain
	// (SPEC §42.13).
	Words OrgWordsSettings `json:"words"`
}

// OrgWordsSettings are the words the core collected from the settings,
// each with where it comes from (none with deny_org_words = false), and
// the bounds of deny_words. The domains of the UPN and the mail of the
// person come on top when a password is set.
type OrgWordsSettings struct {
	Words    []vault.OrgWord `json:"words"`
	MaxWords int             `json:"max_words"`
	// MinLength and MaxLength bound the characters of a word.
	MinLength int `json:"min_length"`
	MaxLength int `json:"max_length"`
}

// AgeSettings is the age of passwords in seconds (0 = no limit): the
// values of the configuration file, those in force and the bounds. The
// stored values are PolicySettings.Stored (max_age_s, console_max_age_s,
// expire_warning_s).
type AgeSettings struct {
	ConfiguredMaxS        int64 `json:"configured_max_s"`
	ConfiguredConsoleMaxS int64 `json:"configured_console_max_s"`
	ConfiguredWarningS    int64 `json:"configured_warning_s"`
	MaxS                  int64 `json:"max_s"`
	ConsoleMaxS           int64 `json:"console_max_s"`
	WarningS              int64 `json:"warning_s"`
	// A limit is 0 or MinMaxS-MaxMaxS; the warning MinWarningS-MaxWarningS.
	MinMaxS     int64 `json:"min_max_s"`
	MaxMaxS     int64 `json:"max_max_s"`
	MinWarningS int64 `json:"min_warning_s"`
	MaxWarningS int64 `json:"max_warning_s"`
}

// BreachedSettings are the settings of the lists by link. A link is shown
// as https://<host>/…: the rest may carry a token. In a request, a line
// that is the shown form of the link in force at the same position keeps
// that link.
type BreachedSettings struct {
	// File: breached_file is set; Off: breached_check = "off".
	File bool `json:"file"`
	Off  bool `json:"off"`
	// The values of the configuration file.
	ConfiguredURLs       []string `json:"configured_urls"`
	ConfiguredRefreshS   int64    `json:"configured_refresh_s"`
	ConfiguredMaxEntries int      `json:"configured_max_entries"`
	// The values in force.
	URLs       []string `json:"urls"`
	RefreshS   int64    `json:"refresh_s"`
	MaxEntries int      `json:"max_entries"`
	// breached_on_sign_in of the configuration file and in force (SPEC
	// §31.9): warn, must_change or off; the console stores only warn or
	// off, and never in place of must_change of the file.
	ConfiguredOnSignIn string `json:"configured_on_sign_in"`
	OnSignIn           string `json:"on_sign_in"`
	// Bounds.
	MaxURLs     int   `json:"max_urls"`
	MinRefreshS int64 `json:"min_refresh_s"`
	MaxRefreshS int64 `json:"max_refresh_s"`
}

// LinkSettings is the lifetime of new links, in seconds.
type LinkSettings struct {
	ConfiguredS int64  `json:"configured_s"`
	StoredS     *int64 `json:"stored_s"`
	EffectiveS  int64  `json:"effective_s"`
	MinS        int64  `json:"min_s"`
	MaxS        int64  `json:"max_s"`
}

// SettingsRequest is the full set of values kept in the store: a value
// that is absent goes back to the configuration.
type SettingsRequest struct {
	Policy   *vault.PolicyOverride  `json:"policy"`
	LinkTTLS *int64                 `json:"link_ttl_s"`
	Page     *vault.PageOverride    `json:"page"`
	Privacy  *privacy.TermsOverride `json:"privacy"`
	// ConfirmNames are the names of accounts the caller was shown and
	// leaves in the own hint under the user name (HintNamesError).
	ConfirmNames []string `json:"confirm_names,omitempty"`
}

// HintNamesError refuses an own hint under the user name with a word that
// is the name of an account of the directory copy, until the caller
// confirms it (SPEC §40.5). Names go to that caller only: the text of the
// error, which logs may keep, has none of them.
type HintNamesError struct{ Names []string }

func (e *HintNamesError) Error() string {
	return "web.portal.username_hint_text names an account of the directory: everybody sees the text before the sign-in"
}

// HintNamesRefusal is the answer to a change refused with HintNamesError
// (409, code confirm).
type HintNamesRefusal struct {
	Error string   `json:"error"`
	Code  string   `json:"code"`
	Names []string `json:"names"`
}

// Refusal is the answer to the error.
func (e *HintNamesError) Refusal() HintNamesRefusal {
	return HintNamesRefusal{Error: e.Error(), Code: "confirm", Names: e.Names}
}

func (s *Server) settingsPanel(w http.ResponseWriter) (SettingsPanel, bool) {
	if s.o.Settings == nil {
		vaultError(w, ErrNoStore)
		return nil, false
	}
	return s.o.Settings, true
}

func (s *Server) handleSettings(w http.ResponseWriter, _ *http.Request, _ *call) {
	p, ok := s.settingsPanel(w)
	if !ok {
		return
	}
	out, err := p.Settings()
	if err != nil {
		vaultError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleSettingsPut(w http.ResponseWriter, r *http.Request, c *call) {
	p, ok := s.settingsPanel(w)
	if !ok {
		return
	}
	var in SettingsRequest
	if !decodeJSON(w, r, &in, false) {
		return
	}
	out, keys, err := p.SetSettings(in, c.token, c.ip)
	var names *HintNamesError
	if errors.As(err, &names) {
		writeJSON(w, http.StatusConflict, names.Refusal())
		return
	}
	if err != nil {
		vaultError(w, err)
		return
	}
	if len(keys) > 0 {
		// The names of the changed keys only: values stay in the store.
		s.o.Events.Emit(events.Event{Event: events.SettingsChanged, Level: events.LevelMedium, ClientIP: c.ip,
			Data: map[string]any{"keys": keys, "by": c.token}})
	}
	writeJSON(w, http.StatusOK, out)
}
