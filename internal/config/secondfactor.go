package config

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
