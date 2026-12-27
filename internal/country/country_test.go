package country

import (
	"slices"
	"strings"
	"testing"
	"unicode"
)

// The lists of SPEC §47.5: the 30 States of the EEA, the 46 member States of
// the Council of Europe and the 8 other parties to Convention No. 108.
func TestAdequate_Lists(t *testing.T) {
	t.Parallel()
	if n := len(setOf(eea)); n != 30 {
		t.Errorf("EEA: %d countries, want 30", n)
	}
	if n := len(adequate); n != 54 {
		t.Errorf("countries without a ground: %d, want 54", n)
	}
	for code := range adequate {
		if !Known(code) {
			t.Errorf("%s is not a code of ISO 3166-1", code)
		}
		if Refused(code) {
			t.Errorf("%s is refused and needs no ground", code)
		}
	}
	for _, code := range []string{"UA", "DE", "IS", "GB", "CH", "TR", "AR", "CV", "MA", "MU", "MX", "SN", "TN", "UY"} {
		if !Adequate(code) {
			t.Errorf("%s needs a ground", code)
		}
	}
	for _, code := range []string{"US", "CN", "IN", "RU", "BY", "", "own", "de", "ZZ"} {
		if Adequate(code) {
			t.Errorf("%q needs no ground", code)
		}
	}
	for _, code := range []string{"RU", "BY"} {
		if !Refused(code) || !Known(code) {
			t.Errorf("%s is accepted", code)
		}
	}
}

func TestNames_Complete(t *testing.T) {
	t.Parallel()
	if errNames != nil {
		t.Fatal(errNames)
	}
	if _, err := parseNames(`AD = ["Andorra"]`); err == nil {
		t.Error("a country without a Ukrainian name is accepted")
	}
	if _, err := parseNames(`AD = `); err == nil {
		t.Error("a broken file is accepted")
	}
	if len(names) != 249 {
		t.Errorf("%d countries, want the 249 of ISO 3166-1", len(names))
	}
	seen := map[string]string{}
	for code, n := range names {
		if len(code) != 2 || strings.ToUpper(code) != code {
			t.Errorf("code %q", code)
		}
		if !strings.ContainsFunc(n[1], func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
			t.Errorf("%s: %q is not Ukrainian", code, n[1])
		}
		if n[0] == "" || strings.ContainsFunc(n[0], func(r rune) bool { return unicode.Is(unicode.Cyrillic, r) }) {
			t.Errorf("%s: %q is not English", code, n[0])
		}
		for _, x := range n {
			if other := seen[x]; other != "" {
				t.Errorf("%s and %s are both %q", code, other, x)
			}
			seen[x] = code
		}
	}
	if Name("uk", "DE") != "Німеччина" || Name("en", "DE") != "Germany" || Name("uk", "ZZ") != "ZZ" {
		t.Errorf("names: %q, %q, %q", Name("uk", "DE"), Name("en", "DE"), Name("uk", "ZZ"))
	}
}

// Every country but the refused ones can be chosen, in the order of the
// alphabet of the language.
func TestCodes_Sorted(t *testing.T) {
	t.Parallel()
	near, others := Codes("uk")
	if len(near) != 54 || len(near)+len(others) != 247 {
		t.Fatalf("%d and %d countries", len(near), len(others))
	}
	if slices.Contains(others, "RU") || slices.Contains(others, "BY") {
		t.Error("a refused country can be chosen")
	}
	at := func(code string) int { return slices.Index(near, code) }
	// І (U+0406) stands before К in the alphabet and before А in Unicode.
	if in := []int{at("AU"), at("AT"), at("BE"), at("GR"), at("IE"), at("CY"), at("UA")}; in[0] >= 0 || !slices.IsSorted(in) {
		t.Errorf("order: %v", near)
	}
	en, _ := Codes("en")
	if i := slices.Index(en, "TR"); en[i-1] != "TN" || en[i+1] != "UA" {
		t.Errorf("Türkiye stands at %d of %v", i, en)
	}
}
