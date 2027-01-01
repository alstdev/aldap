package main

import (
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
)

// cliRecipients are the recipients of the API of the tests: one that gets
// data and three that get none, two of them set in the console.
var cliRecipients = api.Recipients{Unread: true, Items: []api.Recipient{
	{Recipient: config.Recipient{Kind: config.RecipientApp, Name: "crm", Path: "profile.crm", Location: "US", Basis: "DPA 7"}, Key: "profile.crm.data_location"},
	{Recipient: config.Recipient{Kind: config.RecipientApp, Name: "wiki", Path: "profile.wiki", Location: "JP", Problem: config.PlaceNoBasis}, Key: "profile.wiki.transfer_basis", Form: true, Refused: 41},
	{Recipient: config.Recipient{Kind: config.RecipientEvents, Name: "siem", Path: "events.webhook[0]", Problem: config.PlaceMissing}, Key: "events.webhook[0].data_location", Edit: "events.webhook"},
	{Recipient: config.Recipient{Kind: config.RecipientToken, Name: "monitor", Path: "api.token[0]", Problem: config.PlaceMissing}, Key: "api.token[0].data_location"},
}}

// TestPrivacyRecipients: the closed recipients come first, each with what is
// missing and how to set it (SPEC §47.5).
func TestPrivacyRecipients(t *testing.T) {
	r, _ := newPrivacyAPI(t, "Example Org")
	for name, conn := range r.conns(t) {
		t.Run(name, func(t *testing.T) {
			res := runApp(t, "", false, append(append([]string{}, conn...), "privacy", "recipients")...)
			if res.code != 0 {
				t.Fatalf("%+v", res)
			}
			var got []string
			for line := range strings.Lines(res.stdout) {
				got = append(got, strings.Join(strings.Fields(line), " "))
			}
			want := []string{
				"STATE KIND NAME PLACE REFUSED TO DO",
				"CLOSED application wiki JP Japan 41 the country needs a ground of the transfer: aldapctl app set wiki --transfer-basis",
				"CLOSED receiver of events siem - 0 no place is set: events.webhook[0].data_location (the admin panel: settings)",
				"CLOSED API token monitor - 0 no place is set: api.token[0].data_location (the configuration file)",
				`gets data application crm US United States ("DPA 7") 0 -`,
				"the store is locked: the recipients set in the admin panel are not listed",
				"closed: 3; a closed recipient gets no data until its place is set",
			}
			if strings.Join(got, "\n") != strings.Join(want, "\n") {
				t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
			}
			res = runApp(t, "", false, append(append([]string{}, conn...), "privacy", "recipients", "--json")...)
			if res.code != 0 || !strings.Contains(res.stdout, `"problem": "no_basis"`) || !strings.Contains(res.stdout, `"unread": true`) {
				t.Errorf("--json: %+v", res)
			}
		})
	}
}

// TestRecipientWords_CoverCore: every kind and every cause of the core has
// words here.
func TestRecipientWords_CoverCore(t *testing.T) {
	for _, k := range []string{config.RecipientApp, config.RecipientEvents, config.RecipientToken, config.RecipientHosting} {
		if recipientKinds[k] == "" {
			t.Errorf("kind %q has no words", k)
		}
	}
	for _, p := range config.PlaceProblems {
		if recipientProblems[p] == "" {
			t.Errorf("cause %q has no words", p)
		}
	}
	for r, want := range map[*recipientView]string{{Location: "own"}: "own servers", {Location: "DE"}: "DE Germany", {Location: "zz"}: "zz", {}: "-"} {
		if got := placeWords(r); got != want {
			t.Errorf("%+v: %q", r, got)
		}
	}
}
