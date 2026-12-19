package ui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"aldap/internal/licenses"
)

// TestLicenses_Page: the page lists the program with its copyright line
// and the parts of the web container from internal/licenses, which tests
// them against the modules of cmd/aldap-web; the Go standard library is
// named by the catalog.
func TestLicenses_Page(t *testing.T) {
	t.Parallel()
	r, _ := renderer(t, testPages)
	p := r.NewPage(httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil), "t")
	got := p.Licenses()
	if got.Own.Name != programName || got.Own.Text != licenses.Own.Text() || got.Own.Text == "" ||
		!strings.Contains(got.Own.Terms, licenses.Copyright(licenses.Own.Text())) {
		t.Errorf("own entry %+v", got.Own)
	}
	parts := licenses.Web()
	if len(got.Parts) != len(parts) {
		t.Fatalf("%d parts, want %d", len(got.Parts), len(parts))
	}
	for i, part := range parts {
		v := got.Parts[i]
		if v.Text != part.Text() || v.Text == "" || !strings.Contains(v.Terms, part.License) {
			t.Errorf("part %d: %+v", i, v)
		}
		if part.Std() {
			if v.Code || v.Name != p.T(stdNameKey) || v.Name == stdNameKey {
				t.Errorf("the Go standard library: %+v", v)
			}
			continue
		}
		if !v.Code || v.Name != part.Name() {
			t.Errorf("part %d: name %q code %v, want %q", i, v.Name, v.Code, part.Name())
		}
	}
}
