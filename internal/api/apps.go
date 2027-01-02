package api

// This file: the applications described for the console and aldapctl
// (SPEC §32.9): the settings and the selection of a profile, the people
// of its copy and the technical logins.

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"time"

	"aldap/internal/vdir"
)

// Apps describes the applications. The backend of the daemon implements it.
type Apps interface {
	// ProfileView describes a profile; ErrNotFound for an unknown name.
	ProfileView(name string) (ProfileView, error)
	// ProfileUsers lists a page of the people of the copy of a profile;
	// ErrNotFound for an unknown name, ErrNotReplica without a copy.
	ProfileUsers(ctx context.Context, name string, q PeopleQuery) (PeoplePage, error)
	// TechLogins lists the technical logins (client_bind) of the profiles.
	TechLogins() []TechLogin
}

// Where the value of a key of a profile comes from.
const (
	OriginFile        = "file"
	OriginEnvironment = "environment"
	OriginDefault     = "default"
	OriginConsole     = "console"
)

// How a person is included in a profile (vdir.Via*).
const (
	ViaSubtree = vdir.ViaSubtree
	ViaSource  = vdir.ViaSource
	ViaGroup   = vdir.ViaGroup
	ViaFilter  = vdir.ViaFilter
)

// ProfileView describes a profile for its page (GET /v1/profiles/{name}).
type ProfileView struct {
	ProfileInfo
	// Title is the name of the application for people.
	Title string `json:"title,omitempty"`
	// Settings lists every key of the profile and where its value comes
	// from; secrets are "***".
	Settings  []Setting   `json:"settings"`
	Selection Selection   `json:"selection"`
	Fields    []FieldRule `json:"fields"`
	// TechLogin is the technical login of the application (none: absent).
	TechLogin *TechLogin `json:"tech_login,omitempty"`
	// People is the number of people in the copy of the profile; absent
	// without a copy.
	People *int `json:"people,omitempty"`
	// RepeatedCodes tells of an application that repeats a sign-in with a
	// used 2FA code (absent: none seen).
	RepeatedCodes *RepeatedCodes `json:"repeated_codes,omitempty"`
}

// RepeatedCodes counts the refusals of a used 2FA code right after a
// successful sign-in of the same person from the same address: an
// application signs in again with a saved password (SPEC §35.1). It
// reaches as far back as the event buffer.
type RepeatedCodes struct {
	Refusals int       `json:"refusals"`
	People   int       `json:"people"`
	Last     time.Time `json:"last"`
}

// Setting is one key of a profile.
type Setting struct {
	Key string `json:"key"`
	// Value is the value as JSON text.
	Value string `json:"value"`
	// Origin is file, environment, default or console.
	Origin string `json:"origin"`
	// Secret marks a secret: Value is "***" (the web API sends it empty),
	// never the value.
	Secret bool `json:"secret,omitempty"`
	// Level3 marks a key the admin console shows with the permission of
	// the server only (SPEC §33.3): a secret, the file or the variable
	// that holds one, another path to a file, the trap accounts.
	Level3 bool `json:"level3,omitempty"`
	// Pattern is the key as docs/config.md names it,
	// profile.<name>.cache.ttl: the key of its hint (the web API only).
	Pattern string `json:"pattern,omitempty"`
	// Empty marks a key with no value in force (the web API only).
	Empty bool `json:"empty,omitempty"`
	// Hidden marks a key of level 3 without the permission of the
	// server: the web API sends its name and pattern only (SPEC §33.10).
	Hidden bool `json:"hidden,omitempty"`
}

// Selection describes who a profile includes (vdir.Selection).
type Selection struct {
	// Searches are the searches a sync of the copy sends: the base and
	// the resulting filter of each.
	Searches []vdir.SelectionSearch `json:"searches"`
	// Sources are the subtrees, each with the filter of its own.
	Sources []vdir.SelectionSearch `json:"sources"`
	// Groups must all hold the person; one of AnyGroups is enough.
	Groups    []string `json:"groups,omitempty"`
	AnyGroups []string `json:"any_groups,omitempty"`
	// Nested: nested groups count.
	Nested bool `json:"nested,omitempty"`
	// Conditions are the other terms of the filter of the profile.
	Conditions []string `json:"conditions,omitempty"`
	Exclude    string   `json:"exclude,omitempty"`
	// DisabledExcluded: the accounts disabled in the directory are left out.
	DisabledExcluded bool `json:"disabled_excluded"`
}

// SelectionOf renders a vdir.Selection.
func SelectionOf(s *vdir.Selection) Selection {
	return Selection{Searches: s.Searches, Sources: s.Sources, Groups: s.Groups, AnyGroups: s.AnyGroups, Nested: s.Nested,
		Conditions: s.Conditions, Exclude: s.Exclude, DisabledExcluded: s.DisabledExcluded}
}

// FieldRule is how the application gets one attribute: the rule, never
// the values.
type FieldRule struct {
	Name string `json:"name"`
	// From is the directory attribute it is renamed from (attrs.map).
	From string `json:"from,omitempty"`
	// Computed: a template of attrs.computed makes it.
	Computed bool `json:"computed,omitempty"`
	// Mask is the pattern of attrs.mask.
	Mask string `json:"mask,omitempty"`
}

// TechLogin is the technical login of an application (client_bind). Its
// password is never shown.
type TechLogin struct {
	Profile string `json:"profile"`
	Title   string `json:"title,omitempty"`
	DN      string `json:"dn"`
	// Origin is file or environment.
	Origin string `json:"origin"`
	// LastLogin is the last successful sign-in since the service started.
	LastLogin *time.Time `json:"last_login,omitempty"`
	// Failures counts the refused sign-ins of the last day.
	Failures int `json:"failures_day"`
	// Addresses are the refused sign-ins of the last day per address, the
	// latest first (SPEC §42.7).
	Addresses []AddressFailures `json:"failures_by_address,omitempty"`
	// Since is when the record starts: the start of the service.
	Since time.Time `json:"since"`
}

// AddressFailures are the refused sign-ins of a technical login from one
// address in the last day.
type AddressFailures struct {
	Address  string    `json:"address"`
	Failures int       `json:"failures"`
	Last     time.Time `json:"last"`
}

// PeopleQuery selects a page of the people of a profile.
type PeopleQuery struct {
	// Q is a part of the account name, the UPN, the DN or a field.
	Q       string
	Page    int
	PerPage int
}

// Limits of a page of people.
const (
	DefaultPerPage = 50
	MaxPerPage     = 200
	maxPeopleQuery = 256
)

// PeoplePage is one page of the people of a profile.
type PeoplePage struct {
	People  []Person `json:"people"`
	Total   int      `json:"total"`
	Page    int      `json:"page"`
	PerPage int      `json:"per_page"`
}

// Person is one person of the copy of a profile.
type Person struct {
	Account string `json:"account"`
	Key     string `json:"key"`
	DN      string `json:"dn"`
	UPN     string `json:"upn,omitempty"`
	// Access is the state of the access, as in User.
	Access  string `json:"access"`
	Blocked bool   `json:"blocked"`
	// Held: waits for a decision about its name, as in User.
	Held bool `json:"held"`
	// NoTOTP: the application asks for a 2FA code and the person has not
	// connected 2FA, so it refuses the person.
	NoTOTP bool `json:"no_totp,omitempty"`
	// Via is how the person is included: subtree, source, group or
	// filter; ViaDN names the subtree, the source or the group.
	Via   string `json:"via"`
	ViaDN string `json:"via_dn,omitempty"`
	// Fields are the attributes of [web.admin] user_fields the copy keeps.
	Fields []UserField `json:"fields,omitempty"`
}

// UserField is one attribute of a person read from the copy.
type UserField struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// UserApp is one application of a person and how the person is included.
type UserApp struct {
	Profile string `json:"profile"`
	Title   string `json:"title,omitempty"`
	Via     string `json:"via"`
	ViaDN   string `json:"via_dn,omitempty"`
}

func (s *Server) apps(w http.ResponseWriter) (Apps, bool) {
	a, ok := s.o.Backend.(Apps)
	if !ok {
		backendError(w, ErrNotImplemented)
	}
	return a, ok
}

func (s *Server) handleProfileView(w http.ResponseWriter, r *http.Request, _ *call) {
	a, ok := s.apps(w)
	if !ok {
		return
	}
	out, err := a.ProfileView(r.PathValue("name"))
	if err != nil {
		backendError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleProfileUsers(w http.ResponseWriter, r *http.Request, _ *call) {
	a, ok := s.apps(w)
	if !ok {
		return
	}
	q := PeopleQuery{Q: strings.TrimSpace(r.URL.Query().Get("q"))}
	if len(q.Q) > maxPeopleQuery {
		writeError(w, http.StatusBadRequest, "bad_request", "q is too long")
		return
	}
	if q.Page, ok = queryInt(w, r, "page", 1, 1, 1<<20); !ok {
		return
	}
	if q.PerPage, ok = queryInt(w, r, "per_page", DefaultPerPage, 1, MaxPerPage); !ok {
		return
	}
	out, err := a.ProfileUsers(r.Context(), r.PathValue("name"), q)
	if err != nil {
		backendError(w, err)
		return
	}
	if out.People == nil {
		out.People = []Person{}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleTechLogins(w http.ResponseWriter, _ *http.Request, _ *call) {
	a, ok := s.apps(w)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, nonNil(a.TechLogins()))
}

// queryInt reads a whole number of the query within bounds.
func queryInt(w http.ResponseWriter, r *http.Request, name string, def, lo, hi int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		writeError(w, http.StatusBadRequest, "bad_request", name+" must be "+strconv.Itoa(lo)+"-"+strconv.Itoa(hi))
		return 0, false
	}
	return n, true
}
