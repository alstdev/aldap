package config

import (
	"slices"
	"strings"
)

// Values of profile.<name>.second_factor (SPEC §19.3, §36.1).
const (
	SecondFactorNone = "none"
	// SecondFactorTOTP: the bind password is followed by a 2FA code.
	SecondFactorTOTP = "totp"
	// SecondFactorApprove: the person confirms the sign-in.
	SecondFactorApprove = "approve"
	// SecondFactorEither takes a password with a code at once and asks the
	// person about one without.
	SecondFactorEither = "totp_or_approve"
)

// Values of profile.<name>.approve_mode (SPEC §36.5).
const (
	// ApproveAfter: every sign-in asks the person and waits.
	ApproveAfter = "after"
	// ApproveAhead: the person opens sign-in for a short time beforehand.
	ApproveAhead = "ahead"
)

// Channels of profile.<name>.approve_by (SPEC §36.1): the user page, or
// ChannelAPI followed by the name of an API token.
const (
	ChannelPortal = "portal"
	ChannelAPI    = "api:"
)

// Scopes of a trusted system (SPEC §36.3): it sees the requests of people to
// confirm sign-ins, and passes their answers on.
const (
	ScopeApprovalsRead   = "approvals:read"
	ScopeApprovalsDecide = "approvals:decide"
)

// Values of api.token identify_by (SPEC §36.7): how a trusted system names
// a person.
const (
	IdentifyID      = "id"
	IdentifyLogin   = "login"
	IdentifyMail    = "mail"
	IdentifyPairing = "pairing"
)

// Values of api.token fields: what a request tells about the person.
const (
	FieldLogin = "login"
	FieldName  = "name"
	FieldMail  = "mail"
)

// SecondFactors lists the values of profile.<name>.second_factor.
var SecondFactors = []string{SecondFactorNone, SecondFactorTOTP, SecondFactorApprove, SecondFactorEither}

// TakesCode reports whether a profile with the second factor v takes a 2FA
// code after the password.
func TakesCode(v string) bool { return v == SecondFactorTOTP || v == SecondFactorEither }

// TakesApproval reports whether a profile with the second factor v asks the
// person to confirm a sign-in.
func TakesApproval(v string) bool { return v == SecondFactorApprove || v == SecondFactorEither }

// HasSecondFactor reports whether a password alone does not open a profile
// with the second factor v.
func HasSecondFactor(v string) bool { return TakesCode(v) || TakesApproval(v) }

// AsksSecondFactor reports whether the profile asks people for a 2FA code
// or an approval.
func (p *Profile) AsksSecondFactor() bool { return HasSecondFactor(p.SecondFactor) }

// Approval reports whether the profile asks people to confirm sign-ins.
func (p *Profile) Approval() bool { return TakesApproval(p.SecondFactor) }

// Ahead reports whether people open sign-in to the profile beforehand.
func (p *Profile) Ahead() bool { return p.Approval() && p.ApproveMode == ApproveAhead }

// TakesAnswer reports whether the profile takes the answer of the person
// from the channel.
func (p *Profile) TakesAnswer(channel string) bool { return slices.Contains(p.ApproveBy, channel) }

// Identify is identify_by with its default.
func (t *APIToken) Identify() string {
	if t.IdentifyBy == "" {
		return IdentifyID
	}
	return t.IdentifyBy
}

// Trusted reports whether the token is of a system that sees the requests
// of people or passes their answers on. A token with admin is a tool of an
// administrator, not such a system.
func (t *APIToken) Trusted() bool {
	return !slices.Contains(t.Scopes, "admin") && (slices.Contains(t.Scopes, ScopeApprovalsRead) || t.Decides())
}

// Decides reports whether the token passes answers of people on.
func (t *APIToken) Decides() bool { return slices.Contains(t.Scopes, ScopeApprovalsDecide) }

// ApprovalTokens returns the tokens of trusted systems, in the order of the
// configuration.
func (c *Config) ApprovalTokens() []*APIToken {
	var out []*APIToken
	for i := range c.API.Tokens {
		if t := &c.API.Tokens[i]; t.Trusted() {
			out = append(out, t)
		}
	}
	return out
}

// ApprovalToken returns the token of the trusted system called name; nil
// when there is none.
func (c *Config) ApprovalToken(name string) *APIToken {
	for _, t := range c.ApprovalTokens() {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// apiChannel returns the name of the token of a channel of the API.
func apiChannel(channel string) (string, bool) { return strings.CutPrefix(channel, ChannelAPI) }
