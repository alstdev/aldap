package vault

import (
	"errors"
	"strings"
	"testing"
	"time"

	"aldap/internal/totp"
)

// TestStage38d_CodeTolerance covers TESTING 471 and 472 (SPEC §43.2) in the
// vault: without a tolerance only the code of the current step works, the
// right code of a step next to it is refused as such and spends nothing, and
// a used code works for no value.
func TestStage38d_CodeTolerance(t *testing.T) {
	t.Parallel()
	for _, tolerance := range []int{0, 1} {
		f := newFixture(t, func(c *Config) { c.CodeTolerance = tolerance })
		near := CodeNeighbor
		if tolerance == 1 {
			near = CodeGood
		}
		secret := newSecret(t)
		step := func() uint64 { return totp.Step(f.clk.now()) }

		// The connection follows the same rule as a sign-in.
		err := f.v.EnrollTOTP(bob, secret, totp.Code(secret, step()-1), bob.Name, OriginSelf)
		switch {
		case tolerance == 0 && (!errors.Is(err, ErrCodeNeighbor) || !errors.Is(err, ErrCode)):
			t.Errorf("tolerance 0: connected with the code of the step before: %v", err)
		case tolerance == 1 && err != nil:
			t.Errorf("tolerance 1: %v", err)
		}
		if got := f.v.SecretCode(secret, totp.Code(secret, step()+1)); got != near {
			t.Errorf("tolerance %d: a secret not kept yet, the step after: %v", tolerance, got)
		}
		if err := f.v.EnrollTOTP(alice, secret, totp.Code(secret, step()), alice.Name, OriginSelf); err != nil {
			t.Fatal(err)
		}

		for name, off := range map[string]int64{"before": -1, "after": 1} {
			f.clk.add(5 * time.Minute)
			code := totp.Code(secret, uint64(int64(step())+off))
			if got, err := f.v.TOTPValid(alice.Key, code); got != near || err != nil {
				t.Errorf("tolerance %d, the step %s, TOTPValid: %v %v", tolerance, name, got, err)
			}
			if got, _, err := f.v.LookTOTP(alice.Key, code); got != near || err != nil {
				t.Errorf("tolerance %d, the step %s, LookTOTP: %v %v", tolerance, name, got, err)
			}
			if got, err := f.v.CheckTOTP(alice.Key, code); got != near || err != nil {
				t.Errorf("tolerance %d, the step %s, CheckTOTP: %v %v", tolerance, name, got, err)
			}
			if tolerance == 0 {
				// Refused, so not spent: it works in its own 30 seconds, once.
				if off > 0 {
					f.clk.add(totp.Period)
					if got, err := f.v.CheckTOTP(alice.Key, code); got != CodeGood || err != nil {
						t.Errorf("the code of the next step in its own time: %v %v", got, err)
					}
				} else if got, err := f.v.CheckTOTP(alice.Key, totp.Code(secret, step())); got != CodeGood || err != nil {
					t.Errorf("the current code after a refused one: %v %v", got, err)
				}
			}
		}

		// A used code works no more, in its own 30 seconds and after them.
		f.clk.add(5 * time.Minute)
		code := totp.Code(secret, step())
		if got, _ := f.v.CheckTOTP(alice.Key, code); got != CodeGood {
			t.Fatalf("tolerance %d: a fresh code: %v", tolerance, got)
		}
		for range 2 {
			if got, _ := f.v.CheckTOTP(alice.Key, code); got != CodeWrong {
				t.Errorf("tolerance %d: a used code: %v", tolerance, got)
			}
			if got, _, _ := f.v.LookTOTP(alice.Key, code); got != CodeUsed {
				t.Errorf("tolerance %d: a used code, LookTOTP: %v", tolerance, got)
			}
			f.clk.add(totp.Period)
		}
	}
	bad := testConfig()
	bad.CodeTolerance = 2
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "2FA") {
		t.Errorf("a tolerance of 2: %v", err)
	}
}
