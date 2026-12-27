package core

import (
	"context"
	"net/http"
	"time"
)

// Where the value of a key of an application comes from.
const (
	OriginFile        = "file"
	OriginEnvironment = "environment"
	OriginDefault     = "default"
	OriginConsole     = "console"
)

// How a person is included in an application.
const (
	ViaSubtree = "subtree"
	ViaSource  = "source"
	ViaGroup   = "group"
	ViaFilter  = "filter"
)

// AppPage is the page of one application: its settings, who it
// includes, the rules of the fields it sees and its technical login.
type AppPage struct {
	App
	Settings  []AppSetting `json:"settings"`
	Selection Selection    `json:"selection"`
	Fields    []FieldRule  `json:"fields"`
	TechLogin *TechLogin   `json:"tech_login,omitempty"`
	Console   AppConsole   `json:"console"`
	// RepeatedCodes tells of an application that repeats a sign-in with a
	// used 2FA code; nil: none seen.
	RepeatedCodes *RepeatedCodes `json:"repeated_codes,omitempty"`
}

// RepeatedCodes counts the refusals of a used 2FA code right after a
// successful sign-in of the same person from the same address.
type RepeatedCodes struct {
	Refusals int       `json:"refusals"`
	People   int       `json:"people"`
	Last     time.Time `json:"last"`
}

// AppSetting is one key of an application.
type AppSetting struct {
	Key string `json:"key"`
	// Value is the value as JSON text; empty for a secret.
	Value  string `json:"value"`
	Origin string `json:"origin"`
	// Secret marks a secret: only that it is set is shown.
	Secret bool `json:"secret,omitempty"`
	// Level3 marks a key the core shows only with the permission of the
	// server (SPEC §33.3).
	Level3 bool `json:"level3,omitempty"`
	// Pattern is the key as the documentation of the configuration names
	// it: the key of its hint.
	Pattern string `json:"pattern,omitempty"`
	// Empty marks a key with no value in force.
	Empty bool `json:"empty,omitempty"`
	// Hidden marks a key of level 3 without the permission of the server:
	// only its name is known (SPEC §33.10).
	Hidden bool `json:"hidden,omitempty"`
}

// Selection describes who an application includes.
type Selection struct {
	// Searches are the searches the update of the copy sends.
	Searches []Search `json:"searches"`
	// Sources are the subtrees, each with the filter of its own.
	Sources   []Search `json:"sources"`
	Groups    []string `json:"groups,omitempty"`
	AnyGroups []string `json:"any_groups,omitempty"`
	Nested    bool     `json:"nested,omitempty"`
	// Conditions are the other terms of the filter of the application.
	Conditions       []string `json:"conditions,omitempty"`
	Exclude          string   `json:"exclude,omitempty"`
	DisabledExcluded bool     `json:"disabled_excluded"`
}

// Search is a base with a filter.
type Search struct {
	Base   string `json:"base"`
	Filter string `json:"filter,omitempty"`
}

// FieldRule is how an application gets one attribute.
type FieldRule struct {
	Name     string `json:"name"`
	From     string `json:"from,omitempty"`
	Computed bool   `json:"computed,omitempty"`
	Mask     string `json:"mask,omitempty"`
}

// TechLogin is the technical login of an application; its password is
// never shown.
type TechLogin struct {
	Profile   string     `json:"profile"`
	Title     string     `json:"title,omitempty"`
	DN        string     `json:"dn"`
	Origin    string     `json:"origin"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	Failures  int        `json:"failures_day"`
	// Addresses are the refused sign-ins of the last day per address, the
	// latest first.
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

// UserApp is one application of a person and how the person is included.
type UserApp struct {
	Profile string `json:"profile"`
	Title   string `json:"title,omitempty"`
	Via     string `json:"via"`
	ViaDN   string `json:"via_dn,omitempty"`
}

// UserField is one attribute of a person from the directory copies.
type UserField struct {
	Name   string   `json:"name"`
	Values []string `json:"values"`
}

// AppTest is a search as a client of an application would send it.
type AppTest struct {
	Base      string   `json:"base"`
	Scope     string   `json:"scope"`
	Filter    string   `json:"filter"`
	Attrs     []string `json:"attrs"`
	SizeLimit int      `json:"size_limit"`
}

// AppTestResult is what the client would see, with the diagnostics.
type AppTestResult struct {
	ResultCode       int         `json:"result_code"`
	Entries          []TestEntry `json:"entries"`
	DeniedAttrs      []string    `json:"denied_attrs"`
	DeniedTerms      []string    `json:"denied_terms"`
	UpstreamQueries  int         `json:"upstream_queries"`
	EffectiveFilter  string      `json:"effective_filter"`
	UpstreamRequests []Search    `json:"upstream_requests,omitempty"`
	PostFilter       string      `json:"post_filter,omitempty"`
	Honeytoken       string      `json:"honeytoken,omitempty"`
	// Closed: the application gets no data of people.
	Closed     bool    `json:"closed,omitempty"`
	DurationMS float64 `json:"duration_ms"`
}

// TestEntry is one entry the client would get.
type TestEntry struct {
	DN    string              `json:"dn"`
	Attrs map[string][]string `json:"attrs"`
}

// AdminApp returns the page of an application; ErrNotFound for an
// unknown name.
func (c *Client) AdminApp(ctx context.Context, who Caller, name string) (AppPage, error) {
	var out AppPage
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"apps/"+seg(name), nil, &out)
}

// AdminTechLogins returns the technical logins of the applications.
func (c *Client) AdminTechLogins(ctx context.Context, who Caller) ([]TechLogin, error) {
	var out []TechLogin
	return out, c.do(ctx, who, http.MethodGet, adminPrefix+"logins", nil, &out)
}

// AdminAppTest runs a search as a client of an application.
func (c *Client) AdminAppTest(ctx context.Context, who Caller, name string, req AppTest) (AppTestResult, error) {
	var out AppTestResult
	return out, c.do(ctx, who, http.MethodPost, adminPrefix+"apps/"+seg(name)+"/test", req, &out)
}
