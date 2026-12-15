package main

import (
	"strings"
	"testing"

	"aldap/internal/upstream"
)

// TestTUI_UpstreamRefused: a server that refuses the service account is an
// alert like a server that does not answer, and its cause names the
// refusal and the stop of the binds (SPEC §32.4).
func TestTUI_UpstreamRefused(t *testing.T) {
	e := newTUI(t, 200, 24)
	e.press("2")
	lr := e.m.upstreamRows()
	if len(lr.rows) != 3 || len(lr.alert) != 3 {
		t.Fatalf("rows %d, alerts %d", len(lr.rows), len(lr.alert))
	}
	if lr.alert[0] || !lr.alert[1] || !lr.alert[2] {
		t.Errorf("alerts %v, want up false, down and refused true", lr.alert)
	}
	if !strings.Contains(lr.rows[1], "the server refused the connection") {
		t.Errorf("down row: %q", lr.rows[1])
	}
	want := "the directory refuses the service account: invalid password (AD 52e); binds of the service account suspended"
	if !strings.Contains(lr.rows[2], want) || !strings.Contains(lr.detail[2], "cause: "+want) {
		t.Errorf("refused row: %q\ndetail: %q", lr.rows[2], lr.detail[2])
	}
	if v := e.view(); !strings.Contains(v, "refused") {
		t.Errorf("view:\n%s", v)
	}
}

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
