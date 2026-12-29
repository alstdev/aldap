package privacy

import (
	"slices"
	"strings"
	"testing"
)

// The recipients of data and their countries in the notice and in the
// register (SPEC §47.5, TESTING 603).

func placesInputs() Inputs {
	return Inputs{Mode: ModeVault, Controller: "Example Org", Fields: sampleBasis().Fields, Recipients: sampleBasis().Recipients,
		Receivers: []Receiver{{Kind: ReceiverStdout}, {Kind: ReceiverSyslog}, {Kind: ReceiverWebhook, Name: "siem"}, {Kind: ReceiverToken, Name: "panel*"}},
		Places: []Place{
			{Kind: PlaceApp, Name: "Mail", Country: "DE"},
			{Kind: ReceiverStdout, Country: "UA"},
			{Kind: ReceiverSyslog, Country: "FR"},
			{Kind: ReceiverWebhook, Name: "siem", Country: "US", Ground: true, Basis: "contract *12*"},
			{Kind: ReceiverToken, Name: "panel*", Country: "US", Ground: true, Basis: "contract 13"},
			{Kind: PlaceHosting, Country: "JP", Ground: true, Basis: "clauses 14"},
		}}
}

// sectionOf is the text of one section of a document.
func sectionOf(t *testing.T, d Doc, id string) string {
	t.Helper()
	i := slices.IndexFunc(d.Sections, func(s Section) bool { return s.ID == id })
	if i < 0 {
		t.Fatalf("no section %q", id)
	}
	return docText(Doc{Sections: d.Sections[i : i+1]})
}

// TestNotice_Places: «Who receives the data» names every recipient, «Transfer
// abroad» every one outside the country of the law with its country.
// A person learns that there is a ground, not its text.
func TestNotice_Places(t *testing.T) {
	t.Parallel()
	in := placesInputs()
	for _, c := range []struct {
		lang             string
		names, countries []string
	}{
		{LangEN,
			[]string{"The log system of the server receives the events about you", "The log server receives the events about you", "The system «siem» receives the events about you", "The system «panel*» has access to the data about you", "The company that hosts the servers or the backup copies keeps the data about you."},
			[]string{"Mail: Germany", "The log server: France", "siem: United States", "panel*: United States", "The company that hosts the servers or the backup copies: Japan",
				"The " + "organi" + "sation tells the ground of the transfer on request. Countries that need one: United States", ", Japan."}},
		{LangUK,
			[]string{"Система журналів сервера отримує події про вас", "Сервер журналів отримує події про вас", "Система «siem» отримує події про вас", "Система «panel*» має доступ до даних про вас", "Компанія, що розміщує сервери або резервні копії, зберігає дані про вас."},
			[]string{"Mail: Німеччина", "Сервер журналів: Франція", "siem: ", "Компанія, що розміщує сервери або резервні копії: Японія", "Підставу передачі організація повідомляє на запит."}},
	} {
		doc, err := render(c.lang, in, Texts{Abroad: Lang{EN: "More of the administrator.", UK: "Ще від адміністратора."}})
		if err != nil {
			t.Fatal(err)
		}
		who, abroad := sectionOf(t, doc, "recipients"), sectionOf(t, doc, "abroad")
		for _, w := range c.names {
			if !strings.Contains(who, w) {
				t.Errorf("%s: no %q among the recipients:\n%s", c.lang, w, who)
			}
		}
		for _, w := range append(c.countries, map[string]string{LangEN: "More of the administrator.", LangUK: "Ще від адміністратора."}[c.lang]) {
			if !strings.Contains(abroad, w) {
				t.Errorf("%s: no %q in\n%s", c.lang, w, abroad)
			}
		}
		if n := strings.Count(abroad, "Countries that need one"); c.lang == LangEN && (n != 1 || strings.Count(abroad, "United States") != 3) {
			t.Errorf("a country stands twice among those that need a ground:\n%s", abroad)
		}
		text := docText(doc)
		for _, secret := range []string{"contract", "clauses 14", "⟦"} {
			if strings.Contains(text, secret) {
				t.Errorf("%s: the notice has %q:\n%s", c.lang, secret, text)
			}
		}
	}
}

// TestNotice_PlacesOnly: a country without a need of a ground gets no
// sentence about one; recipients of the own servers are no transfer.
func TestNotice_PlacesOnly(t *testing.T) {
	t.Parallel()
	in := placesInputs()
	in.Places = in.Places[:1]
	doc, err := render(LangEN, in, Texts{})
	if err != nil {
		t.Fatal(err)
	}
	if text := sectionOf(t, doc, "abroad"); !strings.Contains(text, "Mail: Germany") || strings.Contains(text, "ground") {
		t.Errorf("the section:\n%s", text)
	}
	in.Places = nil
	if doc, err = render(LangEN, in, Texts{}); err != nil {
		t.Fatal(err)
	}
	if text := sectionOf(t, doc, "abroad"); !strings.Contains(text, "Not transferred.") {
		t.Errorf("a transfer abroad without one:\n%s", text)
	}
}

// TestRegister_Places: the register names the same recipients with the
// ground of each transfer, as text and never as markup.
func TestRegister_Places(t *testing.T) {
	t.Parallel()
	in := placesInputs()
	for _, c := range []struct {
		lang string
		want []string
	}{
		{LangEN, []string{
			"- The log system of the server: the events about people", "- The log server: the events about people", "- System «siem»: the events about people", "- System «panel\\*»: access to the data of people through the API",
			"**Transfer abroad.**\n\n- Mail: Germany\n- The log server: France\n- siem: United States", "ground of the transfer: contract \\*12\\*\n",
			"- panel\\*: ", "ground of the transfer: contract 13\n", "- The company that hosts the servers or the backup copies: Japan; ground of the transfer: clauses 14\n\nMore of the administrator.\n",
		}},
		{LangUK, []string{
			"- Система журналів сервера: події про людей", "- Сервер журналів: події про людей", "- Система «siem»: події про людей", "- Система «panel\\*»: доступ до даних людей через API",
			"**Передача за межі країни.**\n\n- Mail: Німеччина\n- Сервер журналів: Франція\n", "підстава передачі: contract \\*12\\*\n",
		}},
	} {
		draft := Texts{Abroad: Lang{EN: "More of the administrator.", UK: "Ще від адміністратора."}}
		reg, err := renderRegister(c.lang, &registerInputs{Notice: in, Abroad: draft.Abroad, People: -1}, copyDay(2026, 12, 27))
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !strings.Contains(string(reg), w) {
				t.Errorf("%s: no %q in\n%s", c.lang, w, reg)
			}
		}
		if strings.Contains(string(reg), "⟦") {
			t.Errorf("%s: a text is missing:\n%s", c.lang, reg)
		}
	}
}

// TestNotice_PlaceChanged: another recipient, another country or a ground
// that became needed makes the published notice out of date; the text of the
// ground, which the notice does not have, does not.
func TestNotice_PlaceChanged(t *testing.T) {
	t.Parallel()
	in := placesInputs()
	for name, tc := range map[string]struct {
		change func(*Inputs)
		want   bool
	}{
		"nothing":              {func(*Inputs) {}, false},
		"the text of a ground": {func(x *Inputs) { x.Places[3].Basis = "contract 99" }, false},
		"another country":      {func(x *Inputs) { x.Places[0].Country = "FR" }, true},
		"a place taken away":   {func(x *Inputs) { x.Places = x.Places[1:] }, true},
		"another receiver":     {func(x *Inputs) { x.Receivers[2].Name = "other" }, true},
		"a receiver less":      {func(x *Inputs) { x.Receivers = x.Receivers[:3] }, true},
		"a ground needed":      {func(x *Inputs) { x.Places[0].Ground = true }, true},
	} {
		after := placesInputs()
		tc.change(&after)
		if got := slices.Contains(changed(in, after), ReasonRecipients); got != tc.want {
			t.Errorf("%s: recipients changed %v, want %v", name, got, tc.want)
		}
	}
}
