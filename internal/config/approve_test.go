package config

import (
	"strings"
	"testing"
	"time"
)

// approvalProfile is a profile that asks people to confirm sign-ins, with
// everything it needs in proxy.
func approvalProfile(factor, extra string) string {
	return strings.Replace(directoryCode(testStore, extra), `second_factor = "totp"`, `second_factor = "`+factor+`"`, 1)
}

// TestValidate_Approve covers SPEC §36.1 and §36.2 (TESTING 310, 316): the
// values of second_factor, the bounds of [approve] and approve_timeout, and
// what a profile that asks people needs besides.
func TestValidate_Approve(t *testing.T) {
	t.Parallel()
	channel := func(list string) string {
		return "[[notify.channel]]\nname = \"ops\"\ntype = \"webhook\"\nurl = \"https://hooks.example.org/aldap\"\n" + list
	}
	tests := []struct {
		name string
		body string
		path string // of the expected error; "" = none for these keys
		msg  string
		warn bool
	}{
		{"approve", approvalProfile("approve", ""), "", "", false},
		{"either", approvalProfile("totp_or_approve", ""), "", "", false},
		{"timeout", approvalProfile("approve", "approve_timeout = \"45s\"\n"), "", "", false},
		{"another_value", approvalProfile("push", ""), "profile.app.second_factor", "", false},
		{"no_store", strings.Replace(approvalProfile("approve", ""), testStore, "", 1), "profile.app.second_factor", "needs [store]", false},
		{"no_page", strings.Replace(approvalProfile("approve", ""), portalClient, "", 1), "web.client", "on the user page", false},
		{"no_copy", testStore + withProfile("second_factor = \"approve\"\n") + portalClient, "profile.app.second_factor", "add cache.mode = \"replica\"", false},
		{"timeout_short", approvalProfile("approve", "approve_timeout = \"9s\"\n"), "profile.app.approve_timeout", "must be between", false},
		{"timeout_long", approvalProfile("approve", "approve_timeout = \"5m1s\"\n"), "profile.app.approve_timeout", "must be between", false},
		{"timeout_without", approvalProfile("totp", "approve_timeout = \"45s\"\n"), "profile.app.approve_timeout", "needs second_factor = approve", false},
		{"reuse_with_approve", approvalProfile("approve", "totp_reuse_window = \"1h\"\n"), "profile.app.totp_reuse_window", "", false},
		{"section_timeout", approvalProfile("approve", "") + "[approve]\ntimeout = \"9s\"\n", "approve.timeout", "must be between", false},
		{"section_unanswered", approvalProfile("approve", "") + "[approve]\nunanswered_limit = 0\n", "approve.unanswered_limit", "between 1 and 100", false},
		{"section_denied", approvalProfile("approve", "") + "[approve]\ndenied_limit = 101\n", "approve.denied_limit", "between 1 and 100", false},
		{"section_pause", approvalProfile("approve", "") + "[approve]\npause = \"25h\"\n", "approve.pause", "must be between", false},
		{"no_channel", approvalProfile("approve", ""), "notify.channel", "no channel delivers approval_decided", true},
		{"channel_without_pause", approvalProfile("approve", "") + channel("events = [\"approval_decided\"]\n"), "notify.channel", "no channel delivers approval_paused", true},
		{"saved_password", approvalProfile("approve", ""), "profile.app.second_factor", "within 30 seconds of an approval", true},
		{"ahead", approvalProfile("approve", "approve_mode = \"ahead\"\napprove_ahead = \"15m\"\n"), "", "", false},
		{"ahead_either", approvalProfile("totp_or_approve", "approve_mode = \"ahead\"\napprove_ahead = \"30s\"\n"), "", "", false},
		{"mode_unknown", approvalProfile("approve", "approve_mode = \"never\"\n"), "profile.app.approve_mode", "", false},
		{"ahead_with_code", approvalProfile("totp", "approve_mode = \"ahead\"\n"), "profile.app.approve_mode", "needs second_factor = approve", false},
		{"ahead_alone", approvalProfile("none", "approve_mode = \"ahead\"\n"), "profile.app.approve_mode", "needs second_factor = approve", false},
		{"ahead_short", approvalProfile("approve", "approve_mode = \"ahead\"\napprove_ahead = \"29s\"\n"), "profile.app.approve_ahead", "must be between 30s and 15m0s", false},
		{"ahead_long", approvalProfile("approve", "approve_mode = \"ahead\"\napprove_ahead = \"15m1s\"\n"), "profile.app.approve_ahead", "must be between 30s and 15m0s", false},
		{"ahead_timeout", approvalProfile("approve", "approve_mode = \"ahead\"\napprove_timeout = \"45s\"\n"), "profile.app.approve_timeout", "nothing waits", false},
		{"ahead_saved_password", approvalProfile("approve", "approve_mode = \"ahead\"\n"), "profile.app.second_factor", "has not opened sign-in", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rep := Validator{}.Validate(mustLoad(t, tt.body))
			switch {
			case tt.warn:
				if !hasIssue(rep.Warnings, tt.path, tt.msg) {
					t.Errorf("want the warning %q at %s; got %v", tt.msg, tt.path, rep.Warnings)
				}
			case tt.path != "":
				if !hasIssue(rep.Errors, tt.path, tt.msg) {
					t.Errorf("want error %q at %s; got %v", tt.msg, tt.path, rep.Errors)
				}
			default:
				for _, e := range rep.Errors {
					if strings.HasPrefix(e.Path, "profile.app.") || strings.HasPrefix(e.Path, "web.client") || strings.HasPrefix(e.Path, "approve") {
						t.Errorf("unexpected error %s", e)
					}
				}
			}
		})
	}
	// The channel of the default events hears of both.
	if rep := (Validator{}).Validate(mustLoad(t, approvalProfile("approve", "")+channel(""))); hasIssue(rep.Warnings, "notify.channel", "no channel delivers approval_") {
		t.Errorf("a channel with the default events: %v", rep.Warnings)
	}
	// Without such a profile there is no word of it.
	if rep := (Validator{}).Validate(mustLoad(t, directoryCode(testStore, ""))); hasIssue(rep.Warnings, "notify.channel", "approval") {
		t.Errorf("without approvals: %v", rep.Warnings)
	}
}

// TestConfig_ApproveTimeoutOf: the term of the application, or the one of
// [approve].
func TestConfig_ApproveTimeoutOf(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]time.Duration{
		approvalProfile("approve", ""):                                    30 * time.Second,
		approvalProfile("approve", "") + "[approve]\ntimeout = \"20s\"\n": 20 * time.Second,
		approvalProfile("approve", "approve_timeout = \"1m\"\n"):          time.Minute,
	} {
		c := mustLoad(t, body)
		if got := c.ApproveTimeoutOf(c.Profiles["app"]); got != want {
			t.Errorf("%s, want %s", got, want)
		}
		if !c.Approvals() {
			t.Error("the configuration asks nobody")
		}
	}
	if mustLoad(t, directoryCode(testStore, "")).Approvals() {
		t.Error("a 2FA code is no approval")
	}
}

// TestProfile_Ahead: without approve_mode a sign-in asks the person
// afterwards; the open sign-in lasts two minutes unless set (SPEC §36.5).
func TestProfile_Ahead(t *testing.T) {
	t.Parallel()
	for body, want := range map[string]struct {
		ahead bool
		open  time.Duration
	}{
		approvalProfile("approve", ""):                                                   {false, 2 * time.Minute},
		approvalProfile("approve", "approve_mode = \"after\"\n"):                         {false, 2 * time.Minute},
		approvalProfile("totp_or_approve", "approve_mode = \"ahead\"\n"):                 {true, 2 * time.Minute},
		approvalProfile("approve", "approve_mode = \"ahead\"\napprove_ahead = \"5m\"\n"): {true, 5 * time.Minute},
	} {
		p := mustLoad(t, body).Profiles["app"]
		if p.Ahead() != want.ahead || p.ApproveAhead.D() != want.open {
			t.Errorf("ahead %v for %s, want %v for %s", p.Ahead(), p.ApproveAhead.D(), want.ahead, want.open)
		}
	}
}
