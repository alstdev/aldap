package webtest

import (
	"net/http"
	"testing"
)

// TestCheckForbidden_Cases: the check of the headers finds what is missing,
// weaker or doubled, and an address may have only what the list says about
// it (TESTING 652). The list itself is empty.
func TestCheckForbidden_Cases(t *testing.T) {
	t.Parallel()
	if len(loosened) != 0 {
		t.Errorf("%d addresses have a weaker header: the specification names none (SPEC §49.3)", len(loosened))
	}
	const site = "https://app.example.org"
	allowed := map[string]string{"Cross-Origin-Resource-Policy": "cross-origin", "Access-Control-Allow-Origin": site}
	for _, tc := range []struct {
		name    string
		allowed map[string]string
		change  func(h http.Header)
		errs    int
	}{
		{"as required", nil, func(http.Header) {}, 0},
		{"no robots", nil, func(h http.Header) { h.Del("X-Robots-Tag") }, 1},
		{"index", nil, func(h http.Header) { h.Set("X-Robots-Tag", "nofollow") }, 1},
		{"doubled", nil, func(h http.Header) { h.Add("X-Robots-Tag", "all") }, 1},
		{"a site of the same domain", nil, func(h http.Header) { h.Set("Cross-Origin-Resource-Policy", "same-site") }, 1},
		{"every site", nil, func(h http.Header) { h.Set("Cross-Origin-Resource-Policy", "cross-origin") }, 1},
		{"camera", nil, func(h http.Header) { h.Set("Permissions-Policy", "camera=(self)") }, 1},
		{"reads", nil, func(h http.Header) { h.Set("Access-Control-Allow-Origin", "*") }, 1},
		{"reads, odd case", nil, func(h http.Header) { h["access-control-allow-credentials"] = []string{"true"} }, 1},
		{"in the list", allowed, func(h http.Header) {
			h.Set("Cross-Origin-Resource-Policy", "cross-origin")
			h.Set("Access-Control-Allow-Origin", site)
		}, 0},
		{"more than the list says", allowed, func(h http.Header) {
			h.Set("Cross-Origin-Resource-Policy", "cross-origin")
			h.Set("Access-Control-Allow-Origin", "*")
			h.Set("Access-Control-Allow-Credentials", "true")
		}, 2},
	} {
		h := http.Header{}
		for name, value := range forbidden {
			h.Set(name, value)
		}
		tc.change(h)
		r := &recorder{}
		checkForbidden(r, tc.allowed, "portal /x", h)
		if len(r.errs) != tc.errs {
			t.Errorf("%s: %d findings, want %d: %q", tc.name, len(r.errs), tc.errs, r.errs)
		}
	}
}
