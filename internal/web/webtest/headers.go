package webtest

import (
	"net/http"
	"slices"
	"strings"
)

// forbidden are the headers of every answer of both roles that forbid what
// no page needs (SPEC §20.3, §49.3).
var forbidden = map[string]string{
	"X-Robots-Tag":                 "noindex, nofollow",
	"Cross-Origin-Resource-Policy": "same-origin",
	"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), payment=(), usb=(), serial=(), hid=(), midi=(), display-capture=()",
}

// loosened are the addresses with a weaker header, by «role path» ("portal
// /password"), each with the headers it may have. Only the specification of a
// stage adds one (SPEC §49.3). There is none.
var loosened = map[string]map[string]string{}

// CheckForbidden fails the test unless an answer has the headers of
// forbidden, once each, and no Access-Control-* header, or what loosened
// allows for its address.
func CheckForbidden(t Reporter, role, path string, h http.Header) {
	t.Helper()
	checkForbidden(t, loosened[role+" "+path], role+" "+path, h)
}

func checkForbidden(t Reporter, allowed map[string]string, address string, h http.Header) {
	t.Helper()
	for name, want := range forbidden {
		if other, ok := allowed[name]; ok {
			want = other
		}
		if got := h.Values(name); !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %s = %q, want %q", address, name, got, want)
		}
	}
	for name, got := range h {
		if !strings.HasPrefix(http.CanonicalHeaderKey(name), "Access-Control-") {
			continue
		}
		if want, ok := allowed[http.CanonicalHeaderKey(name)]; !ok || !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %s = %q lets another site in", address, name, got)
		}
	}
}
