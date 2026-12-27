package privacy

import (
	"bytes"
	"encoding/json"
	"flag"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite the notices of the page tests in internal/web/portal/testdata")

// mockupNotice is the notice of the mockups of the user page: the inputs
// that make the document the mockups show.
func mockupNotice(lang string) (Inputs, Texts) {
	fields := []Field{{Attr: "givenName"}, {Attr: "sn"}, {Attr: "uid"}, {Attr: "mail"}, {Attr: "telephoneNumber"},
		{Attr: "mobile"}, {Attr: "title"}, {Attr: "departmentNumber"}, {Attr: "employeeNumber"}, {Attr: "parent"},
		{Attr: "memberOf"}, {Attr: "sshPublicKey"}}
	// The names of the applications are the names the administrator gave
	// them; the mockups name them in the language of the page.
	mail, linux, address := "Mail", "Linux servers", "1 Example Street, Example City"
	if lang == LangUK {
		mail, linux, address = "Пошта", "Сервери Linux", "вул. Зразкова, 1, м. Зразок"
	}
	in := Inputs{Mode: ModeStandalone, Controller: "Example Org", Address: address, Contact: "privacy@example.org", Fields: fields,
		Recipients: []Recipient{
			{Name: mail, Fields: []Field{{Attr: "uid"}, {Attr: "mail"}, {Attr: "givenName"}, {Attr: "sn"}}},
			{Name: "VPN", Fields: []Field{{Attr: "uid"}, {Attr: "memberOf"}}},
			{Name: linux, Fields: []Field{{Attr: "uid"}, {Attr: "memberOf"}, {Attr: "sshPublicKey"}}},
		},
		GraceDays: 30, AnonymiseAfterDays: 1095, ChangeNoticeDays: 7, BrowserDays: 90, EventDays: 365, Failures: true, Inactivity: true}
	texts := Texts{
		Intro: Lang{
			EN: "Example Org keeps a record of its employees and gives them access to work applications. This notice describes which of your data this needs, where it comes from, who receives it and how long it is kept.",
			UK: "Example Org веде облік працівників і дає їм доступ до робочих застосунків. Тут описано, які ваші дані для цього потрібні, звідки вони, кому передаються і скільки зберігаються.",
		},
		Where: Lang{EN: "On a server of the organisation in Ukraine.", UK: "На сервері організації в Україні."}, //nolint:misspell // the text of the mockup
	}
	return in, texts
}

var (
	blockTag  = regexp.MustCompile(`(?s)<(?:/?(?:li|ul|h1|h2|div|section|p|footer|header|main|button|a)\b[^>]*|span style="display: block[^"]*")>`)
	anyTag    = regexp.MustCompile(`(?s)<[^>]*>`)
	scriptTag = regexp.MustCompile(`(?s)<(script|svg)\b.*?</(script|svg)>`)
	spaces    = regexp.MustCompile(`\s+`)
)

// mockupLines returns the lines of text of the main part of a mockup: a
// block element starts a line, an inline one does not.
func mockupLines(t *testing.T, path string) []string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	if i := strings.Index(s, "<main"); i >= 0 {
		s = s[i:]
	}
	s = scriptTag.ReplaceAllString(s, "")
	s = blockTag.ReplaceAllString(s, "\n")
	s = html.UnescapeString(anyTag.ReplaceAllString(s, ""))
	var out []string
	for line := range strings.SplitSeq(s, "\n") {
		if line = strings.TrimSpace(spaces.ReplaceAllString(line, " ")); line != "" {
			out = append(out, line)
		}
	}
	return out
}

// docLines returns the lines of a document as a page shows them.
func docLines(d Doc) []string {
	var out []string
	runs := func(rs []Run) {
		var b strings.Builder
		for _, r := range rs {
			b.WriteString(r.Text)
		}
		if b.Len() > 0 {
			out = append(out, b.String())
		}
	}
	blocks := func(bs []Block) {
		for _, bl := range bs {
			runs(bl.Para)
			for _, it := range bl.List {
				runs(it)
			}
		}
	}
	blocks(d.Intro)
	for _, s := range d.Sections {
		out = append(out, s.Heading)
		blocks(s.Blocks)
	}
	return out
}

// TestRender_Mockups: the notice made of the inputs of the mockups reads
// the same as the mockups, line by line, in both languages; the pages of
// the user page are tested with this document.
func TestRender_Mockups(t *testing.T) {
	published := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	for lang, version := range map[string]string{LangEN: "Version 4 of 14 Dec 2026", LangUK: "Версія 4 від 14 груд. 2026"} {
		in, texts := mockupNotice(lang)
		doc, err := render(lang, in, texts)
		if err != nil {
			t.Fatal(err)
		}
		got := docLines(doc)
		for _, page := range []string{"portal-notice-read", "portal-notice", "portal-set-password-notice"} {
			lines := mockupLines(t, filepath.Join("..", "..", "docs", "ui", "mockups", lang, page+".html"))
			start := slices.Index(lines, version)
			if start < 0 {
				t.Fatalf("%s/%s: no line %q", lang, page, version)
			}
			start++
			if page != "portal-notice-read" {
				// The line that says why the page is shown.
				start++
			}
			if start+len(got) > len(lines) {
				t.Errorf("%s/%s: the mockup is shorter than the notice", lang, page)
				continue
			}
			for i, line := range got {
				if lines[start+i] != line {
					t.Errorf("%s/%s, line %d:\n got  %q\n want %q", lang, page, i, line, lines[start+i])
				}
			}
		}

		data, err := json.MarshalIndent(struct {
			Version   int       `json:"version"`
			Published time.Time `json:"published"`
			Doc       Doc       `json:"doc"`
		}{4, published, doc}, "", "\t")
		if err != nil {
			t.Fatal(err)
		}
		data = append(data, '\n')
		golden := filepath.Join("..", "web", "portal", "testdata", "notice-"+lang+".json")
		if *update {
			if err := os.MkdirAll(filepath.Dir(golden), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(golden, data, 0o600); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatalf("%v (go test ./internal/privacy -run TestRender_Mockups -update)", err)
		}
		if !bytes.Equal(data, want) {
			t.Errorf("%s differs from the notice (go test ./internal/privacy -run TestRender_Mockups -update)", golden)
		}
	}
}
