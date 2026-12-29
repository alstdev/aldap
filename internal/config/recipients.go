package config

// This file: the recipients of data of people and where they are (SPEC
// §47.5). A recipient without a place, or without the ground its country
// needs, gets nothing: an application answers nobody, an event receiver gets
// no event, a token opens no call.

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"aldap/internal/country"
)

// PlaceOwn is the data_location of a recipient on the servers of the
// organization: in the country of the controller.
const PlaceOwn = "own"

// Kinds of recipients.
const (
	RecipientApp     = "app"
	RecipientEvents  = "events"
	RecipientToken   = "token"
	RecipientHosting = "hosting"
)

// Why a recipient gets no data (Recipient.Problem).
const (
	// PlaceMissing: data_location is not set.
	PlaceMissing = "no_place"
	// PlaceUnknown: data_location is neither "own" nor the code of a country.
	PlaceUnknown = "unknown_place"
	// PlaceRefused: data goes to the country on no ground.
	PlaceRefused = "refused_country"
	// PlaceNoBasis: the country needs a ground and transfer_basis is empty.
	PlaceNoBasis = "no_basis"
)

// PlaceProblems lists the values of Recipient.Problem.
var PlaceProblems = []string{PlaceMissing, PlaceUnknown, PlaceRefused, PlaceNoBasis}

// maxBasis bounds transfer_basis, in characters.
const maxBasis = 256

// Names of the event receivers that have none of their own.
const (
	ReceiverStdout = "stdout"
	ReceiverSyslog = "syslog"
)

// noPeopleScopes are the scopes of a token that open no data of people and
// no events about them: the one list of SPEC §47.5. Every other scope makes
// the holder of the token a recipient, a new one too until it is added here.
var noPeopleScopes = map[string]bool{"status:read": true}

// ReadsPeople reports a token whose scopes open data of people or events
// about them.
func (t *APIToken) ReadsPeople() bool {
	return slices.ContainsFunc(t.Scopes, func(s string) bool { return !noPeopleScopes[s] })
}

// Recipient is one receiver of data of people.
type Recipient struct {
	// Kind is RecipientApp, RecipientEvents, RecipientToken or
	// RecipientHosting; Name is the profile, the receiver of events or the
	// token.
	Kind string `json:"kind"`
	Name string `json:"name"`
	// Path is the table of the configuration the recipient is in.
	Path string `json:"path"`
	// Location and Basis are data_location and transfer_basis.
	Location string `json:"data_location"`
	Basis    string `json:"transfer_basis,omitempty"`
	// Problem is why the recipient gets nothing; "" when its place is known.
	Problem string `json:"problem,omitempty"`
}

// Table is the table of the recipient without the number of an array: with
// Name it names the recipient across configurations. A webhook may be called
// "syslog".
func (r *Recipient) Table() string {
	t, _, _ := strings.Cut(r.Path, "[")
	return t
}

// Same reports the recipient of another configuration.
func (r *Recipient) Same(o *Recipient) bool { return r.Table() == o.Table() && r.Name == o.Name }

// Country is the code of the country of the recipient, "" on the servers of
// the organization or without a known one.
func (r *Recipient) Country() string {
	if r.Location == PlaceOwn || !country.Known(r.Location) {
		return ""
	}
	return r.Location
}

// PlaceProblem tells why a recipient with this place gets no data, "" when
// it does.
func PlaceProblem(location, basis string) string {
	switch {
	case location == "":
		return PlaceMissing
	case location == PlaceOwn:
		return ""
	case !country.Known(location):
		return PlaceUnknown
	case country.Refused(location):
		return PlaceRefused
	case !country.Adequate(location) && strings.TrimSpace(basis) == "":
		return PlaceNoBasis
	}
	return ""
}

// ProblemText says in words what to do about the place of the recipient.
func (r *Recipient) ProblemText() string {
	switch r.Problem {
	case PlaceMissing:
		return `not set: say where the data goes, "own" for the servers of the organization or the code of the country, such as "DE"`
	case PlaceUnknown:
		return fmt.Sprintf(`%q is neither "own" nor the code of a country (two capital letters of ISO 3166-1, such as "DE")`, r.Location)
	case PlaceRefused:
		return fmt.Sprintf("%s: data of people does not go to this country on any ground", r.Location)
	case PlaceNoBasis:
		return fmt.Sprintf("required for %s: the country is neither in the European Economic Area nor a party to Convention No. 108 of the Council of Europe; name the ground of the transfer, such as the number of the contract", r.Location)
	}
	return ""
}

// ProblemKey is the key of the configuration to set for the problem.
func (r *Recipient) ProblemKey() string {
	if r.Problem == PlaceNoBasis {
		return r.Path + ".transfer_basis"
	}
	return r.Path + ".data_location"
}

// IsRecipient reports a profile that gives data of people to an application:
// not one of made-up people (mode = "mock" or "honeypot").
func (p *Profile) IsRecipient() bool { return p.Mode == "" || p.Mode == "proxy" }

// Recipients lists everybody the configuration gives data of people to: the
// applications, the receivers of events, the tokens of the API and the
// hosting provider.
func (c *Config) Recipients() []Recipient {
	var out []Recipient
	add := func(kind, name, path, location, basis string) {
		out = append(out, Recipient{Kind: kind, Name: name, Path: path, Location: location, Basis: basis, Problem: PlaceProblem(location, basis)})
	}
	for _, name := range sortedKeys(c.Profiles) {
		if p := c.Profiles[name]; p.IsRecipient() {
			add(RecipientApp, name, "profile."+name, p.DataLocation, p.TransferBasis)
		}
	}
	if s := &c.Events.Stdout; s.Enabled {
		add(RecipientEvents, ReceiverStdout, "events.stdout", s.DataLocation, s.TransferBasis)
	}
	if s := &c.Events.Syslog; s.Enabled {
		add(RecipientEvents, ReceiverSyslog, "events.syslog", s.DataLocation, s.TransferBasis)
	}
	for i := range c.Events.Webhooks {
		w := &c.Events.Webhooks[i]
		add(RecipientEvents, w.Name, fmt.Sprintf("events.webhook[%d]", i), w.DataLocation, w.TransferBasis)
	}
	for i := range c.API.Tokens {
		if t := &c.API.Tokens[i]; t.ReadsPeople() {
			add(RecipientToken, t.Name, fmt.Sprintf("api.token[%d]", i), t.DataLocation, t.TransferBasis)
		}
	}
	if h := &c.Privacy.Hosting; h.DataLocation != "" && h.DataLocation != PlaceOwn {
		add(RecipientHosting, "", "privacy.hosting", h.DataLocation, h.TransferBasis)
	}
	return out
}

// ClosesRecipients reports whether a recipient without a place gets nothing:
// everywhere the personal data section works. In proxy without it the
// recipient works as before, with a warning of aldap check.
func (c *Config) ClosesRecipients() bool { return c.PrivacySection() }

// ClosedRecipients lists the recipients that get nothing. The hosting
// provider is not among them: its place is checked with the configuration.
func (c *Config) ClosedRecipients() []Recipient {
	if !c.ClosesRecipients() {
		return nil
	}
	return c.unplaced()
}

// unplaced lists the recipients with a problem of their place.
func (c *Config) unplaced() []Recipient {
	return slices.DeleteFunc(c.Recipients(), func(r Recipient) bool { return r.Problem == "" || r.Kind == RecipientHosting })
}

// Closed reports why the recipient gets nothing, "" when it does.
func (c *Config) Closed(kind, name string) string {
	for _, r := range c.ClosedRecipients() {
		if r.Kind == kind && r.Name == name {
			return r.Problem
		}
	}
	return ""
}

// PlaceIssues are the findings about the places of the recipients.
func (c *Config) PlaceIssues() (errs, warnings []Issue) { return c.IssuesOf(c.Recipients()) }

// IssuesOf are the findings of aldap check about the places of in: errors
// where a recipient without one gets nothing, else warnings. The place of
// the hosting provider is checked with the configuration.
func (c *Config) IssuesOf(in []Recipient) (errs, warnings []Issue) {
	for i := range in {
		r := &in[i]
		if r.Problem == "" || r.Kind == RecipientHosting {
			continue
		}
		is := Issue{Path: r.ProblemKey(), Msg: r.ProblemText()}
		if c.ClosesRecipients() {
			is.Msg += "; until then it gets no data"
			errs = append(errs, is)
			continue
		}
		warnings = append(warnings, is)
	}
	return errs, warnings
}

// NewlyUnplaced lists the recipients of c a change must not save (SPEC
// §47.5): those without a place that before does not have, or has with
// another place. A recipient left as it was does not hold back a change of
// something else, unless it is this change that makes the place count: it
// turns on the personal data section in proxy.
func (c *Config) NewlyUnplaced(before *Config) []Recipient {
	var was []Recipient
	if before.ClosesRecipients() {
		was = before.Recipients()
	}
	return slices.DeleteFunc(c.ClosedRecipients(), func(r Recipient) bool {
		return slices.ContainsFunc(was, func(o Recipient) bool {
			return r.Same(&o) && o.Location == r.Location && o.Basis == r.Basis
		})
	})
}

// validatePlaces checks the text of every transfer_basis and the place of
// the hosting provider. A missing place of the others is not among the
// errors: the core starts, and only that recipient is closed (PlaceIssues).
func validatePlaces(c *Config, rep *Report) {
	for _, r := range c.Recipients() {
		if err := checkBasis(r.Basis); err != "" {
			rep.errorf(r.Path+".transfer_basis", "%s", err)
		}
		if r.Kind == RecipientHosting && r.Problem != "" {
			rep.errorf(r.ProblemKey(), "%s", r.ProblemText())
		}
	}
}

// checkBasis is what is wrong with the text of a ground.
func checkBasis(v string) string {
	switch {
	case !utf8.ValidString(v):
		return "must be valid UTF-8"
	case utf8.RuneCountInString(v) > maxBasis:
		return fmt.Sprintf("must be at most %d characters", maxBasis)
	case strings.ContainsFunc(v, unicode.IsControl):
		return "must not contain control characters"
	}
	return ""
}
