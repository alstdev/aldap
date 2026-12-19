package main

import (
	"testing"

	"aldap/internal/upstream"
)

// TestCauseText: no cause is a dash; a refusal without a stop has no
// suffix.
func TestCauseText(t *testing.T) {
	for _, c := range []struct {
		cause     *upstream.Cause
		suspended bool
		want      string
	}{
		{nil, false, "-"},
		{&upstream.Cause{Class: upstream.CauseTimeout}, false, "no answer in time"},
		{&upstream.Cause{Class: upstream.CauseServiceBind, ResultCode: 49, ADData: "530"}, false, "the directory refuses the service account: sign-in not permitted at this time (AD 530)"},
		{&upstream.Cause{Class: upstream.CauseServiceBind, ResultCode: 49, ADData: "775"}, true, "the directory refuses the service account: account locked out (AD 775); binds of the service account suspended"},
	} {
		if got := causeText(c.cause, c.suspended); got != c.want {
			t.Errorf("%+v: %q, want %q", c.cause, got, c.want)
		}
	}
}
