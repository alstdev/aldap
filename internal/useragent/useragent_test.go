package useragent

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	t.Parallel()
	const webkit = "AppleWebKit/537.36 (KHTML, like Gecko) "
	for _, tt := range []struct{ name, agent, kind, system string }{
		{"chrome on windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + "Chrome/140.0.0.0 Safari/537.36", Chrome, Windows},
		{"edge on windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + "Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", Edge, Windows},
		{"opera on macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " + webkit + "Chrome/140.0.0.0 Safari/537.36 OPR/120.0.0.0", Opera, MacOS},
		{"firefox on linux", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", Firefox, Linux},
		{"safari on macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", Safari, MacOS},
		{"safari on iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", Safari, IOS},
		{"chrome on iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.0.0 Mobile/15E148 Safari/604.1", Chrome, IOS},
		{"samsung on android", "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) " + webkit + "SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36", Samsung, Android},
		{"chrome on chromeos", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) " + webkit + "Chrome/140.0.0.0 Safari/537.36", Chrome, ChromeOS},
		{"something else", "curl/8.5.0 <script>", Other, Other},
		{"nothing", "", Other, Other},
	} {
		got := Parse(tt.agent)
		if got != (Name{Browser: tt.kind, System: tt.system}) {
			t.Errorf("%s: %+v", tt.name, got)
		}
		if again := ParseName(got.String()); again != got {
			t.Errorf("%s: %q read back as %+v", tt.name, got, again)
		}
	}
}

// TestParseName_Foreign: only the codes of the lists pass, so no part of a
// User-Agent reaches the core, whatever a web container sends.
func TestParseName_Foreign(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		text string
		want Name
	}{
		{"", Name{Other, Other}},
		{"/", Name{Other, Other}},
		{"firefox", Name{Firefox, Other}},
		{"linux/firefox", Name{Other, Other}},
		{"Firefox/Linux", Name{Other, Other}},
		{"firefox/linux/x", Name{Firefox, Other}},
		{"other/windows", Name{Other, Windows}},
		{"Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", Name{Other, Other}},
	} {
		if got := ParseName(tt.text); got != tt.want {
			t.Errorf("%q: %+v, want %+v", tt.text, got, tt.want)
		}
	}
	if got := Parse(strings.Repeat("x", 2*maxHeader) + " Firefox/140.0"); got != (Name{Other, Other}) {
		t.Errorf("a mark past the bound: %+v", got)
	}
}
