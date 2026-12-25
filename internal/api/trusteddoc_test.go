package api_test

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/api"
)

// TestTrustedSystemDoc is TESTING 366: docs/trusted-system.md names every
// call of a trusted system with its scope as the API and the OpenAPI
// document do, no other call, only refusals the API gives, all seven
// requirements, and no product.
func TestTrustedSystemDoc(t *testing.T) {
	raw, err := os.ReadFile("../../docs/trusted-system.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	row := regexp.MustCompile("(?m)^\\| `([A-Z]+ /v1/[^` ]+)` \\| `([a-z:]+)` \\|")
	rows := row.FindAllStringSubmatch(doc, -1)
	named := make([]string, 0, len(rows))
	for _, m := range rows {
		named = append(named, m[1]+" "+m[2])
	}
	var served []string
	for _, r := range api.Routes() {
		if r.Scope == api.ScopeApprovalsRead || r.Scope == api.ScopeApprovalsDecide {
			served = append(served, r.Method+" "+r.Path+" "+r.Scope)
		}
	}
	slices.Sort(named)
	slices.Sort(served)
	if len(served) == 0 || !slices.Equal(named, served) {
		t.Errorf("the calls of the document:\n%q\nof the API:\n%q", named, served)
	}
	spec := openAPIOps(t)
	for _, call := range named {
		if !slices.Contains(spec, call) {
			t.Errorf("%q is not in docs/openapi.yaml", call)
		}
	}
	// Calls in the text and in the examples.
	id := regexp.MustCompile("[0-9a-f]{32}")
	for _, m := range regexp.MustCompile("(GET|POST|PUT|DELETE) (/v1/[^` ?]+)").FindAllStringSubmatch(doc, -1) {
		call := m[1] + " " + id.ReplaceAllString(m[2], "{id}") + " "
		if !slices.ContainsFunc(served, func(s string) bool { return strings.HasPrefix(s, call) }) {
			t.Errorf("the document names %q", strings.TrimSpace(call))
		}
	}
	for _, m := range regexp.MustCompile("`(approvals:[a-z]+)`").FindAllStringSubmatch(doc, -1) {
		if m[1] != api.ScopeApprovalsRead && m[1] != api.ScopeApprovalsDecide {
			t.Errorf("the document names the scope %q", m[1])
		}
	}

	src := ""
	for _, f := range []string{"api.go", "approvals.go", "denials.go", "trusted.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		src += string(b)
	}
	refusals := regexp.MustCompile("`[45][0-9]{2} ([a-z_]+)`").FindAllStringSubmatch(doc, -1)
	if len(refusals) < 8 {
		t.Errorf("%d refusals in the document", len(refusals))
	}
	for _, m := range refusals {
		if !strings.Contains(src, `"`+m[1]+`"`) {
			t.Errorf("the API gives no refusal %q", m[1])
		}
	}

	_, rest, _ := strings.Cut(doc, "\n## Requirements\n")
	list, _, _ := strings.Cut(rest, "\n## ")
	if n := len(regexp.MustCompile(`(?m)^[1-7]\. \*\*`).FindAllString(list, -1)); n != 7 {
		t.Errorf("%d requirements, want the 7 of SPEC §36.7", n)
	}
	// The kinds of systems are named, never a product.
	products := regexp.MustCompile(`(?i)\b(slack|telegram|whatsapp|viber|signal|teams|mattermost|element|rocket\.?chat|zulip|discord|skype|webex|zoom|asterisk|3cx|freepbx|jira|servicenow|zendesk|glpi|otrs|okta|duo|authy|microsoft|google|apple|firebase|android|ios)\b`)
	if m := products.FindString(doc); m != "" {
		t.Errorf("the document names the product %q", m)
	}
}
