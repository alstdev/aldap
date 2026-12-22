package browsers

import "testing"

func TestParseAgent(t *testing.T) {
	t.Parallel()
	const webkit = "AppleWebKit/537.36 (KHTML, like Gecko) "
	for _, tt := range []struct{ name, agent, kind, system string }{
		{"chrome on windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + "Chrome/140.0.0.0 Safari/537.36", KindChrome, SystemWindows},
		{"edge on windows", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) " + webkit + "Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", KindEdge, SystemWindows},
		{"opera on macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " + webkit + "Chrome/140.0.0.0 Safari/537.36 OPR/120.0.0.0", KindOpera, SystemMacOS},
		{"firefox on linux", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", KindFirefox, SystemLinux},
		{"safari on macos", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", KindSafari, SystemMacOS},
		{"safari on iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", KindSafari, SystemIOS},
		{"chrome on iphone", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0.0.0 Mobile/15E148 Safari/604.1", KindChrome, SystemIOS},
		{"samsung on android", "Mozilla/5.0 (Linux; Android 14; SAMSUNG SM-S918B) " + webkit + "SamsungBrowser/27.0 Chrome/125.0.0.0 Mobile Safari/537.36", KindSamsung, SystemAndroid},
		{"chrome on chromeos", "Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) " + webkit + "Chrome/140.0.0.0 Safari/537.36", KindChrome, SystemChromeOS},
		{"something else", "curl/8.5.0 <script>", KindOther, KindOther},
		{"nothing", "", KindOther, KindOther},
	} {
		if kind, system := ParseAgent(tt.agent); kind != tt.kind || system != tt.system {
			t.Errorf("%s: %s on %s", tt.name, kind, system)
		}
	}
}
