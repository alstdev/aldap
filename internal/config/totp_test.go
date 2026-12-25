package config

import "testing"

// TestValidate_TOTPTolerance is TESTING.md 472: the default takes the code
// of the current step only, 1 is a warning and another value an error (SPEC
// §43.2).
func TestValidate_TOTPTolerance(t *testing.T) {
	t.Parallel()
	const path = "totp.tolerance"
	for _, tt := range []struct {
		name, body string
		want       int
		err, warn  bool
	}{
		{"default", "", 0, false, false},
		{"zero", "[totp]\ntolerance = 0\n", 0, false, false},
		{"one", "[totp]\ntolerance = 1\n", 1, false, true},
		{"two", "[totp]\ntolerance = 2\n", 2, true, false},
		{"negative", "[totp]\ntolerance = -1\n", -1, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			c := mustLoad(t, testStore+tt.body)
			if c.TOTP.Tolerance != tt.want {
				t.Errorf("the tolerance is %d, want %d", c.TOTP.Tolerance, tt.want)
			}
			rep := Validator{}.Validate(c)
			if got := hasIssue(rep.Errors, path, "must be 0 or 1"); got != tt.err {
				t.Errorf("error %v, want %v: %v", got, tt.err, rep.Errors)
			}
			if got := hasIssue(rep.Warnings, path, "minute and a half"); got != tt.warn {
				t.Errorf("warning %v, want %v: %v", got, tt.warn, rep.Warnings)
			}
		})
	}
}
