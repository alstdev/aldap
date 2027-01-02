package privacy

import (
	"os"
	"slices"
	"strings"
	"testing"

	"aldap/internal/events"
	"aldap/internal/events/schematest"
)

// The country of the law and the automated decisions in the notice and the
// register (SPEC §47.3, §47.5; TESTING 645, 646).

// TestNotice_HomeCountry: a recipient in the country of the law is no
// transfer abroad, of whichever kind it is, and stays among those who
// receive the data.
func TestNotice_HomeCountry(t *testing.T) {
	t.Parallel()
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	for _, home := range []Place{
		{Kind: PlaceApp, Name: "Mail"}, {Kind: ReceiverStdout}, {Kind: ReceiverSyslog}, {Kind: ReceiverWebhook, Name: "siem"},
		{Kind: ReceiverToken, Name: "monitor"}, {Kind: PlaceHosting},
	} {
		home.Country = LawCountry
		in := Inputs{Mode: ModeVault, Controller: "Example Org", Fields: sampleBasis().Fields, Places: []Place{home}}
		switch home.Kind {
		case PlaceApp:
			in.Recipients = []Recipient{{Name: home.Name, Fields: sampleBasis().Fields}}
		case PlaceHosting:
		default:
			in.Receivers = []Receiver{{Kind: home.Kind, Name: home.Name}}
		}
		both := in
		both.Places = []Place{home, {Kind: PlaceApp, Name: "Wiki", Country: "DE"}}
		for _, lang := range []string{LangEN, LangUK} {
			c := all[lang]
			name := c.placeName(&home, func(s string) string { return s })
			for what, tc := range map[string]struct {
				in   Inputs
				want string
			}{"alone": {in, c.t("notice.abroad_default")}, "beside another": {both, "Wiki"}} {
				doc, err := render(lang, tc.in, Texts{})
				if err != nil {
					t.Fatal(err)
				}
				reg, err := renderRegister(lang, &registerInputs{Notice: tc.in, People: -1}, copyDay(2026, 12, 29))
				if err != nil {
					t.Fatal(err)
				}
				who, abroad := sectionOf(t, doc, "recipients"), sectionOf(t, doc, "abroad")
				before, after, ok := strings.Cut(string(reg), c.t("register.abroad"))
				if !ok {
					t.Fatalf("the register has no transfer abroad:\n%s", reg)
				}
				after, _, _ = strings.Cut(after, "\n**")
				for where, text := range map[string]string{"notice": abroad, "register": after} {
					if strings.Contains(text, name) || strings.Contains(text, "Ukraine") || strings.Contains(text, "Україна") || !strings.Contains(text, tc.want) {
						t.Errorf("%s, %s %s: the transfer abroad of the %s:\n%s", lang, home.Kind, what, where, text)
					}
				}
				_, given, ok := strings.Cut(before, c.t("register.recipients"))
				if !ok {
					t.Fatalf("the register has no recipients:\n%s", reg)
				}
				for where, text := range map[string]string{"notice": who, "register": given} {
					if !strings.Contains(strings.ToLower(text), strings.ToLower(name)) {
						t.Errorf("%s, %s %s: %q is not among the recipients of the %s:\n%s", lang, home.Kind, what, name, where, text)
					}
				}
			}
		}
	}
}

// TestNotice_HomeCountryStale: a notice published while such a recipient
// stood under the transfer abroad, or without the hosting provider among
// the recipients, is out of date; one that has neither is not.
func TestNotice_HomeCountryStale(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		places []Place
		want   bool
	}{
		"at home":       {[]Place{{Kind: PlaceApp, Name: "Mail", Country: LawCountry}}, true},
		"hosted":        {[]Place{{Kind: PlaceHosting, Country: "DE"}}, true},
		"abroad":        {[]Place{{Kind: PlaceApp, Name: "Mail", Country: "DE"}}, false},
		"own servers":   {nil, false},
		"home and away": {[]Place{{Kind: ReceiverSyslog, Country: "DE"}, {Kind: ReceiverStdout, Country: LawCountry}}, true},
	} {
		before, now := Inputs{Places: tc.places}, Inputs{Places: tc.places, Law: LawCountry}
		if got := slices.Equal(changed(before, now), []string{ReasonRecipients}); got != tc.want {
			t.Errorf("%s: reasons %v, want the recipients: %v", name, changed(before, now), tc.want)
		}
		if got := changed(now, now); got != nil {
			t.Errorf("%s: a notice of now is out of date: %v", name, got)
		}
	}
}

// automatedLines are the lines of the section «Automated decisions», each
// with the switch that brings it.
var automatedLines = map[string]func(*Inputs){
	"notice.automated_failures":   func(in *Inputs) { in.Failures = true },
	"notice.automated_inactivity": func(in *Inputs) { in.Inactivity = true },
	"notice.automated_pause":      func(in *Inputs) { in.Approvals = true },
	"notice.automated_lockdown":   func(in *Inputs) { in.Lockdown = true },
	"notice.automated_names":      func(in *Inputs) { in.Names = true },
}

// Why a refusal needs no line of its own.
const (
	noWrong  = "the answer to this attempt: what was typed is wrong"
	noPeople = "a person decided it, in the directory or in Insigno"
	noAnswer = "the answer, or its lack, to this very request"
	noSetup  = "the person has not set up the password or the second factor yet"
	noTerm   = "the password has to be replaced: the person does it on the user page"
	noServer = "the state of the server, the same for everyone"
	noID     = "the directory does not tell who the person is: its entry has no identifier of its own"
	noEntry  = "the directory has no entry of the person any more, or not where Insigno looks for people"
	noPace   = "too many requests at once: the next one passes"
)

// refusals are all the reasons a sign-in is refused for: the line of the
// decision Insigno took itself, or why it is none.
var refusals = map[string]string{
	"ip_locked": "notice.automated_failures", "account_locked": "notice.automated_failures", "blocked": "notice.automated_failures",
	"account_inactive": "notice.automated_inactivity", "app_inactive": "notice.automated_inactivity",
	"approve_paused": "notice.automated_pause", "lockdown": "notice.automated_lockdown",
	"name_held": "notice.automated_names",

	"invalid_password": noWrong, "invalid_credentials": noWrong, "unknown_account": noWrong, "anonymous": noWrong, "negative_cache": noWrong,
	"totp_invalid": noWrong, "totp_neighbor": noWrong, "totp_replayed": noWrong, "step_up_invalid": noWrong, "link_invalid": noWrong,

	"disabled": noPeople, "locked_in_ad": noPeople, "expired": noPeople, "not_member": noPeople, "blocked_local": noPeople, "no_access": noPeople,
	"console_role": noPeople, "recipient_closed": noPeople,

	"approve_timeout": noAnswer, "approve_denied": noAnswer, "approve_canceled": noAnswer, "approve_window_closed": noAnswer,

	"no_local_password": noSetup, "no_app_password": noSetup, "no_console_password": noSetup, "totp_not_enrolled": noSetup, "totp_required": noSetup,
	"approve_not_enrolled": noSetup, "no_session_key": noSetup,

	"password_expired": noTerm, "must_change": noTerm,

	"upstream_error": noServer, "service_refused": noServer, "store_locked": noServer, "store_error": noServer, "unavailable": noServer,

	"no_id": noID, "entry_gone": noEntry,

	"rate_limited": noPace, "busy": noPace, "approve_busy": noPace,
}

// TestAutomated_EveryRefusal: every reason a sign-in is refused for is
// either a decision the notice explains or named here as none.
func TestAutomated_EveryRefusal(t *testing.T) {
	t.Parallel()
	schema, err := os.ReadFile("../../docs/events.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	used := map[string]bool{}
	for _, kind := range []string{events.BindFail, events.BindBlocked, events.WebLoginFail} {
		for _, reason := range schematest.Reasons(t, schema, kind) {
			line, ok := refusals[reason]
			if !ok {
				t.Errorf("%s %s: is it a decision Insigno takes itself? Give it a line of «Automated decisions» or say why not", kind, reason)
			}
			used[reason], used[line] = true, true
		}
	}
	for reason := range refusals {
		if !used[reason] {
			t.Errorf("no sign-in is refused for %s", reason)
		}
	}
	for key := range automatedLines {
		if !used[key] {
			t.Errorf("no refusal belongs to %s", key)
		}
	}
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	for lang, c := range all {
		for key := range c.texts {
			if _, ok := automatedLines[key]; !ok && strings.HasPrefix(key, "notice.automated_") &&
				!slices.Contains([]string{"text", "none", "rights", "contact"}, strings.TrimPrefix(key, "notice.automated_")) {
				t.Errorf("%s: %s belongs to no switch", lang, key)
			}
		}
	}
}

// TestAutomated_Lines: a line stands where its decision is on, and only
// there.
func TestAutomated_Lines(t *testing.T) {
	t.Parallel()
	all, err := catalogs()
	if err != nil {
		t.Fatal(err)
	}
	for on, set := range automatedLines {
		in := Inputs{Mode: ModeVault, Controller: "Example Org", Contact: "c@example.org"}
		set(&in)
		for lang, c := range all {
			doc, err := render(lang, in, Texts{})
			if err != nil {
				t.Fatal(err)
			}
			text := sectionOf(t, doc, "automated")
			for key := range automatedLines {
				if got := strings.Contains(text, c.t(key)); got != (key == on) {
					t.Errorf("%s, %s: the line %s: %v\n%s", lang, on, key, got, text)
				}
			}
			if !strings.Contains(text, c.t("notice.automated_rights")) || strings.Contains(text, c.t("notice.automated_none")) {
				t.Errorf("%s, %s: the section:\n%s", lang, on, text)
			}
		}
	}
}

// TestAutomated_Stale: a decision switched on or off, or one the notice in
// force does not explain yet, makes it out of date with one reason.
func TestAutomated_Stale(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		before, now Inputs
		want        []string
	}{
		"lockdown on":             {Inputs{}, Inputs{Lockdown: true}, []string{ReasonLocks}},
		"lockdown off":            {Inputs{Lockdown: true}, Inputs{}, []string{ReasonLocks}},
		"names, a version before": {Inputs{}, Inputs{Names: true}, []string{ReasonLocks}},
		"approvals on":            {Inputs{}, Inputs{Approvals: true, Pause: true}, []string{ReasonApprovals}},
		"approvals off":           {Inputs{Approvals: true, Pause: true}, Inputs{}, []string{ReasonApprovals}},
		"approvals from an older": {Inputs{Approvals: true}, Inputs{Approvals: true, Pause: true}, []string{ReasonLocks}},
		"the same":                {Inputs{Approvals: true, Pause: true, Lockdown: true}, Inputs{Approvals: true, Pause: true, Lockdown: true}, nil},
	} {
		if got := changed(tc.before, tc.now); !slices.Equal(got, tc.want) {
			t.Errorf("%s: reasons %v, want %v", name, got, tc.want)
		}
	}
}
