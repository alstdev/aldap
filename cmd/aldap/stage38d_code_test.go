package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestStage38d_CheckTolerance is TESTING.md 472: aldap check names a wider
// tolerance of 2FA codes and refuses one of more than a step.
func TestStage38d_CheckTolerance(t *testing.T) {
	for _, s := range []struct {
		extra, want string
		code        int
	}{
		{"", "", 0},
		{"[totp]\ntolerance = 1\n", "totp.tolerance", 0},
		{"[totp]\ntolerance = 2\n", "totp.tolerance", 1},
	} {
		var out, errOut bytes.Buffer
		code := runCheck([]string{"--config", checkConfig(t, s.extra)}, &out, &errOut)
		all := out.String() + errOut.String()
		if (code != 0) != (s.code != 0) || strings.Contains(all, "totp.tolerance") != (s.want != "") {
			t.Errorf("%q: exit %d, want %d\n%s", s.extra, code, s.code, all)
		}
	}
}
