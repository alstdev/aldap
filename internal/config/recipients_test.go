package config

import (
	"slices"
	"strings"
	"testing"
)

// The recipients of data of people and their places (SPEC §47.5, TESTING
// 599, 600 and 602).

// recipientHook is a receiver of events without a place.
const recipientHook = "\n[[events.webhook]]\nname = \"siem\"\nurl = \"https://siem.example.org/in\"\n"

// placed is the configuration of the tests with the place of the profile set.
func placed(place string) string {
	return "[server]\nmode = \"vault\"\n" + strings.Replace(minimalTOML, "[profile.app]\n", "[profile.app]\n"+place, 1) + "\n" + testStore
}

// TestPlaceProblem is TESTING.md 600: the servers of the organization and a
// country of the list need no ground, another country needs one, and two
// countries are refused with any ground.
func TestPlaceProblem(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ location, basis, want string }{
		{"", "", PlaceMissing},
		{"", "contract 7", PlaceMissing},
		{"own", "", ""},
		{"Own", "", PlaceUnknown},
		{"DE", "", ""},
		{"UA", "", ""},
		{"UY", "", ""},
		{"de", "", PlaceUnknown},
		{"XX", "contract 7", PlaceUnknown},
		{"Germany", "", PlaceUnknown},
		{"US", "", PlaceNoBasis},
		{"US", " \t", PlaceNoBasis},
		{"US", "contract 7", ""},
		{"RU", "contract 7", PlaceRefused},
		{"BY", "contract 7", PlaceRefused},
		{"RU", "", PlaceRefused},
	} {
		if got := PlaceProblem(tc.location, tc.basis); got != tc.want {
			t.Errorf("%q with %q: %q, want %q", tc.location, tc.basis, got, tc.want)
		}
		r := Recipient{Location: tc.location, Basis: tc.basis, Problem: tc.want}
		if (r.ProblemText() == "") != (tc.want == "") {
			t.Errorf("%q: the text %q does not match the cause %q", tc.location, r.ProblemText(), tc.want)
		}
	}
	for _, p := range PlaceProblems {
		if (&Recipient{Problem: p, Location: "US"}).ProblemText() == "" {
			t.Errorf("the cause %q has no text", p)
		}
	}
}

// TestRecipients_Kinds: everybody who gets data is listed, and nobody else:
// neither made-up people of a trap, nor a token that reads none of them, nor
// a receiver that is switched off, nor the file of events of the server.
func TestRecipients_Kinds(t *testing.T) {
	t.Parallel()
	c := mustLoad(t, placed("data_location = \"own\"\n")+recipientHook+`
[events.syslog]
enabled = true
network = "tls"
address = "siem.example.org:6514"
data_location = "DE"
[events.stdout]
enabled = true
[events.file]
enabled = true
path = "/var/log/aldap/events.jsonl"
[profile.trap]
mode = "honeypot"
[[api.token]]
name = "monitor"
scopes = ["status:read"]
[[api.token]]
name = "reader"
scopes = ["status:read", "dir:read"]
data_location = "JP"
transfer_basis = "contract 7"
[privacy.hosting]
data_location = "FR"
`)
	in := c.Recipients()
	got := make([]string, 0, len(in))
	for _, r := range in {
		got = append(got, r.Kind+" "+r.Name+" "+r.Path+" "+r.Location+" "+r.Problem)
	}
	want := []string{
		"app app profile.app own ",
		"events stdout events.stdout  no_place",
		"events syslog events.syslog DE ",
		"events siem events.webhook[0]  no_place",
		"token reader api.token[1] JP ",
		"hosting  privacy.hosting FR ",
	}
	if !slices.Equal(got, want) {
		t.Errorf("recipients\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if c.Closed(RecipientEvents, "siem") != PlaceMissing || c.Closed(RecipientApp, "app") != "" || c.Closed(RecipientToken, "monitor") != "" {
		t.Error("the closed recipients are others")
	}
}

// TestReadsPeople: every scope but the state of the server makes the holder
// of the token a recipient, a scope this list does not know too.
func TestReadsPeople(t *testing.T) {
	t.Parallel()
	for scopes, want := range map[string]bool{
		"": false, "status:read": false,
		"events:read": true, "locks:read": true, "locks:write": true, "dir:read": true, "dir:write": true, "admin": true,
		ScopePasswordsRead: true, ScopeInactivityRead: true, ScopeApprovalsRead: true, ScopeApprovalsDecide: true,
		"status:read locks:read": true, "status:read of:tomorrow": true,
	} {
		if got := (&APIToken{Scopes: strings.Fields(scopes)}).ReadsPeople(); got != want {
			t.Errorf("scopes %q: reads people %v, want %v", scopes, got, want)
		}
	}
}

// TestPlaceIssues is TESTING.md 599 and 602: a recipient without a place is
// an error of the check that names its key where the personal data section
// works, a warning in proxy without it, and never keeps the core from
// starting.
func TestPlaceIssues(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		body           string
		errs, warnings []string
	}{
		"vault, no place":  {placed("") + recipientHook, []string{"events.webhook[0].data_location", "profile.app.data_location"}, nil},
		"vault, no ground": {placed("data_location = \"US\"\n"), []string{"profile.app.transfer_basis"}, nil},
		"vault, a place":   {placed("data_location = \"DE\"\n"), nil, nil},
		"proxy":            {minimalTOML + recipientHook, nil, []string{"events.webhook[0].data_location", "profile.app.data_location"}},
		"proxy, a country": {strings.Replace(minimalTOML, "[profile.app]\n", "[profile.app]\ndata_location = \"RU\"\ntransfer_basis = \"contract\"\n", 1), nil, []string{"profile.app.data_location"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := mustLoad(t, tc.body)
			paths := func(in []Issue) []string {
				var out []string
				for _, i := range in {
					// The output of the server is a recipient in proxy.
					if i.Path != "events.stdout.data_location" {
						out = append(out, i.Path)
					}
				}
				slices.Sort(out)
				return out
			}
			errs, warnings := c.PlaceIssues()
			if !slices.Equal(paths(errs), tc.errs) || !slices.Equal(paths(warnings), tc.warnings) {
				t.Errorf("errors %q, warnings %q; want %q and %q", paths(errs), paths(warnings), tc.errs, tc.warnings)
			}
			for _, i := range validate(c).Errors {
				if strings.Contains(i.Path, "data_location") || strings.Contains(i.Path, "transfer_basis") {
					t.Errorf("the core does not start: %+v", i)
				}
			}
		})
	}
}

// TestPlaces_Validated: the place of the hosting provider and the text of
// every ground are checked with the configuration.
func TestPlaces_Validated(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ body, path string }{
		"hosting in a refused country": {placed("") + "[privacy.hosting]\ndata_location = \"RU\"\ntransfer_basis = \"x\"\n", "privacy.hosting.data_location"},
		"hosting without a ground":     {placed("") + "[privacy.hosting]\ndata_location = \"US\"\n", "privacy.hosting.transfer_basis"},
		"hosting, no country":          {placed("") + "[privacy.hosting]\ndata_location = \"abroad\"\n", "privacy.hosting.data_location"},
		"hosting":                      {placed("") + "[privacy.hosting]\ndata_location = \"DE\"\n", ""},
		"own hosting":                  {placed("") + "[privacy.hosting]\ndata_location = \"own\"\n", ""},
		"a line break in a ground":     {placed("data_location = \"US\"\ntransfer_basis = \"a\\nb\"\n"), "profile.app.transfer_basis"},
		"a long ground":                {placed("data_location = \"US\"\ntransfer_basis = \"" + strings.Repeat("ї", maxBasis+1) + "\"\n"), "profile.app.transfer_basis"},
		"a ground as long as may be":   {placed("data_location = \"US\"\ntransfer_basis = \"" + strings.Repeat("ї", maxBasis) + "\"\n"), ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, i := range validate(mustLoad(t, tc.body)).Errors {
				if strings.Contains(i.Path, "data_location") || strings.Contains(i.Path, "transfer_basis") {
					got = append(got, i.Path)
				}
			}
			if want := strings.Fields(tc.path); !slices.Equal(got, want) {
				t.Errorf("errors of %q, want %q", got, want)
			}
		})
	}
}

// TestNewlyUnplaced: a change may leave a recipient as it is, but not add
// one without a place nor take a place away.
func TestNewlyUnplaced(t *testing.T) {
	t.Parallel()
	hook := func(name, place string) string {
		return "\n[[events.webhook]]\nname = \"" + name + "\"\nurl = \"https://siem.example.org/in\"\n" + place
	}
	const own = "data_location = \"own\"\n"
	withTOTP := strings.Replace(minimalTOML, "[profile.app]\n", "[profile.app]\nsecond_factor = \"totp\"\n", 1) + "\n" + testStore
	for name, tc := range map[string]struct {
		before, after string
		want          []string
	}{
		"left without a place":     {placed(""), placed(""), nil},
		"another recipient is new": {placed(""), placed("") + hook("siem", ""), []string{"events.webhook[0].data_location"}},
		"a new one with a place":   {placed(""), placed("") + hook("siem", own), nil},
		"the place taken away":     {placed(own), placed(""), []string{"profile.app.data_location"}},
		"the place spoiled":        {placed(own), placed("data_location = \"US\"\n"), []string{"profile.app.transfer_basis"}},
		"from bad to worse":        {placed("data_location = \"US\"\n"), placed("data_location = \"RU\"\n"), []string{"profile.app.data_location"}},
		"another number in the array": {placed("") + hook("siem", "") + hook("other", own), placed("") + hook("other", own) + hook("siem", ""),
			nil},
		"in proxy": {minimalTOML, minimalTOML + hook("siem", ""), nil},
		// Until now a place did not count: this change closes everybody
		// without one, also those it does not touch.
		"the personal data section turned on in proxy": {minimalTOML + hook("siem", "") + hook("other", own), withTOTP + hook("siem", "") + hook("other", own),
			[]string{"profile.app.data_location", "events.webhook[0].data_location"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var got []string
			for _, r := range mustLoad(t, tc.after).NewlyUnplaced(mustLoad(t, tc.before)) {
				got = append(got, r.ProblemKey())
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("%q, want %q", got, tc.want)
			}
		})
	}
}

// TestRecipient_Same: a webhook may be called as another receiver is.
func TestRecipient_Same(t *testing.T) {
	t.Parallel()
	c := mustLoad(t, placed("")+"\n[events.syslog]\nenabled = true\nnetwork = \"tls\"\naddress = \"siem.example.org:6514\"\ndata_location = \"own\"\n"+
		"[[events.webhook]]\nname = \"syslog\"\nurl = \"https://siem.example.org/in\"\n")
	in := c.Recipients()
	if len(in) != 3 || in[1].Same(&in[2]) || !in[2].Same(&Recipient{Name: "syslog", Path: "events.webhook[7]"}) {
		t.Errorf("%+v", in)
	}
}
