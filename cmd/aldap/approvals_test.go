package main

import (
	"testing"

	"aldap/internal/config"
	"aldap/internal/webapi"
)

// TestProfileEdit_KindOfTheFile: the console switches the second factor of
// an application of the file on and off; the kind stays the one of the
// file, so nobody turns a confirmation into a code from the console
// (SPEC §36.1).
func TestProfileEdit_KindOfTheFile(t *testing.T) {
	t.Parallel()
	b := func(v bool) *bool { return &v }
	for _, tc := range []struct {
		file string
		on   bool
		want string // the value over the file; "" = the file stays
	}{
		{config.SecondFactorNone, true, config.SecondFactorTOTP},
		{config.SecondFactorNone, false, ""},
		{config.SecondFactorTOTP, true, ""},
		{config.SecondFactorTOTP, false, config.SecondFactorNone},
		{config.SecondFactorApprove, true, ""},
		{config.SecondFactorApprove, false, config.SecondFactorNone},
		{config.SecondFactorEither, true, ""},
		{config.SecondFactorEither, false, config.SecondFactorNone},
	} {
		p := &config.Profile{Mode: "proxy", Auth: "local", SecondFactor: tc.file}
		kept, err := editOf(p, webapi.EditRequest{SecondFactor: b(tc.on)})
		if err != nil {
			t.Fatal(err)
		}
		if (kept.SecondFactor != nil) != (tc.want != "") {
			t.Errorf("%s, switch %v: kept %v", tc.file, tc.on, kept.SecondFactor)
		}
		e, err := profileEdit(p, kept)
		if err != nil {
			t.Fatal(err)
		}
		got := ""
		if e.SecondFactor != nil {
			got = *e.SecondFactor
		}
		if got != tc.want {
			t.Errorf("%s, switch %v: %q, want %q", tc.file, tc.on, got, tc.want)
		}
	}
}
