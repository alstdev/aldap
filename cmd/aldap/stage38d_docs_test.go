package main

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// docSection returns the text of the section of a document from its heading
// to the next heading of the same or a higher level.
func docSection(t *testing.T, doc, heading string) string {
	t.Helper()
	text := repoFile(t, doc)
	_, rest, ok := strings.Cut("\n"+text, "\n"+heading)
	if !ok {
		t.Fatalf("%s has no section %q", doc, heading)
	}
	level := len(heading) - len(strings.TrimLeft(heading, "#"))
	if loc := regexp.MustCompile(`(?m)^#{1,` + string(rune('0'+level)) + `} `).FindStringIndex(rest); loc != nil {
		rest = rest[:loc[0]]
	}
	return rest
}

// TestStage38d_AcceptedDeviations (scenario 486): docs/limitations.md lists
// every deviation the owner accepted in SPEC §43.10, no other one, with the
// date. The test does not read SPEC.md: a change of the list is a decision of
// the owner and is made in the three places.
func TestStage38d_AcceptedDeviations(t *testing.T) {
	want := []string{
		"6.2.4, 6.2.12", "6.3.3", "6.5.2, 11.5.1", "11.2.2", "11.2.3", "11.4.1, 11.4.2", "12.1.2", "12.2.2", "12.3.1", "13.2.1",
		"6.3.1", "14.3.1",
	}
	doc := docSection(t, "docs/limitations.md", "## Accepted deviations from the standard")
	rows := regexp.MustCompile(`(?m)^\| ((?:\d+\.\d+\.\d+(?:, )?)+) \|`).FindAllStringSubmatch(doc, -1)
	got := make([]string, 0, len(rows))
	for _, m := range rows {
		got = append(got, m[1])
	}
	if !slices.Equal(got, want) {
		t.Errorf("docs/limitations.md: %q, accepted: %q", got, want)
	}
	if !strings.Contains(doc, "**2027-12-25**") {
		t.Error("docs/limitations.md does not name the date the deviations end")
	}
	for _, word := range []string{"Windows", "answer time of the user page", "nightly checks of the branch `develop`"} {
		if !strings.Contains(strings.Join(strings.Fields(doc), " "), word) {
			t.Errorf("docs/limitations.md does not name %q among the accepted points", word)
		}
	}
}

// TestStage38d_OldestDomainController (scenario 485): the documents an
// administrator reads before the installation name the oldest supported
// version of Active Directory.
func TestStage38d_OldestDomainController(t *testing.T) {
	for doc, text := range map[string]string{
		"README.md":          repoFile(t, "README.md"),
		"docs/upstream.md":   docSection(t, "docs/upstream.md", "## Versions of Active Directory"),
		"docs/standalone.md": repoFile(t, "docs/standalone.md"),
	} {
		if !strings.Contains(strings.Join(strings.Fields(text), " "), "Windows Server 2012 R2 or newer") && !strings.Contains(text, "oldest supported domain controller runs Windows Server 2012 R2") {
			t.Errorf("%s does not name the oldest supported domain controller", doc)
		}
	}
}

// TestStage38d_WaysOfDirectoryPasswords: the conditions for a user page on
// the internet name every setting that lets a password of a directory
// through the page.
func TestStage38d_WaysOfDirectoryPasswords(t *testing.T) {
	audit := docSection(t, "docs/AUDIT.md", "## Висновок: чи може сторінка користувача дивитися в інтернет")
	table := match1(t, `(?s)(   \| Шлях пароля каталогу на сторінку .*?\n)\n`, audit, "the table of the ways")
	page := strings.Join(strings.Fields(docSection(t, "docs/vault.md", "### User page")), " ")
	for _, c := range []struct{ audit, page string }{
		{"`transition_until`", "no transition period"},
		{"`[web.portal] password = \"directory\"`", "`[web.portal] password = \"aldap\"`"},
		{"`second_factor`", "checks a code before the password of the directory"},
		{"`[web.portal] self_enroll_until`", "`self_enroll_until`"},
		{"`[migration] capture_until`", "`[migration] capture_until`"},
	} {
		if !strings.Contains(table, c.audit) {
			t.Errorf("docs/AUDIT.md: the table of the ways has no row with %s", c.audit)
		}
		if !strings.Contains(page, c.page) {
			t.Errorf("docs/vault.md «User page» does not name %q", c.page)
		}
	}
}
