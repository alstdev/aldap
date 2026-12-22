package browsers

import "strings"

// Families of browsers; anything else is KindOther.
const (
	KindChrome  = "chrome"
	KindEdge    = "edge"
	KindFirefox = "firefox"
	KindOpera   = "opera"
	KindSafari  = "safari"
	KindSamsung = "samsung"
	KindOther   = "other"
)

// Operating systems; anything else is KindOther.
const (
	SystemAndroid  = "android"
	SystemChromeOS = "chromeos"
	SystemIOS      = "ios"
	SystemLinux    = "linux"
	SystemMacOS    = "macos"
	SystemWindows  = "windows"
)

// token is a mark of a User-Agent and what it stands for.
type token struct{ mark, name string }

// kinds are the marks of the families, the more specific first: most
// browsers also carry the marks of Chrome and Safari.
var kinds = []token{
	{"edg/", KindEdge}, {"edga/", KindEdge}, {"edgios/", KindEdge},
	{"opr/", KindOpera}, {"opt/", KindOpera},
	{"samsungbrowser/", KindSamsung},
	{"firefox/", KindFirefox}, {"fxios/", KindFirefox},
	{"crios/", KindChrome}, {"chrome/", KindChrome}, {"chromium/", KindChrome},
	{"safari/", KindSafari},
}

// systems are the marks of the operating systems, the more specific
// first: Android names Linux too, and iOS names Mac OS X.
var systems = []token{
	{"android", SystemAndroid}, {"iphone", SystemIOS}, {"ipad", SystemIOS}, {"ipod", SystemIOS},
	{"windows", SystemWindows}, {"cros ", SystemChromeOS}, {"mac os x", SystemMacOS}, {"macintosh", SystemMacOS}, {"linux", SystemLinux},
}

// ParseAgent names the browser and the system of a User-Agent: a code of
// the lists above, never a part of the header itself. The header is what
// the browser says of itself; it is a description, not a check.
func ParseAgent(agent string) (kind, system string) {
	agent = strings.ToLower(agent)
	return first(kinds, agent), first(systems, agent)
}

func first(list []token, agent string) string {
	for _, t := range list {
		if strings.Contains(agent, t.mark) {
			return t.name
		}
	}
	return KindOther
}
