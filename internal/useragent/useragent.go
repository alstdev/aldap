// Package useragent names the browser and the operating system of a
// User-Agent by codes of a closed list. The web container reads the
// header and passes the two codes on; the core takes nothing else, so the
// header itself is neither kept nor shown (SPEC §42.14).
package useragent

import (
	"slices"
	"strings"
)

// Other is a browser or a system that is not on the lists below.
const Other = "other"

// Families of browsers.
const (
	Chrome  = "chrome"
	Edge    = "edge"
	Firefox = "firefox"
	Opera   = "opera"
	Safari  = "safari"
	Samsung = "samsung"
)

// Operating systems.
const (
	Android  = "android"
	ChromeOS = "chromeos"
	IOS      = "ios"
	Linux    = "linux"
	MacOS    = "macos"
	Windows  = "windows"
)

// token is a mark of a User-Agent and what it stands for.
type token struct{ mark, name string }

// kinds are the marks of the families, the more specific first: most
// browsers also carry the marks of Chrome and Safari.
var kinds = []token{
	{"edg/", Edge}, {"edga/", Edge}, {"edgios/", Edge},
	{"opr/", Opera}, {"opt/", Opera},
	{"samsungbrowser/", Samsung},
	{"firefox/", Firefox}, {"fxios/", Firefox},
	{"crios/", Chrome}, {"chrome/", Chrome}, {"chromium/", Chrome},
	{"safari/", Safari},
}

// systems are the marks of the operating systems, the more specific
// first: Android names Linux too, and iOS names Mac OS X.
var systems = []token{
	{"android", Android}, {"iphone", IOS}, {"ipad", IOS}, {"ipod", IOS},
	{"windows", Windows}, {"cros ", ChromeOS}, {"mac os x", MacOS}, {"macintosh", MacOS}, {"linux", Linux},
}

// maxHeader bounds the part of a User-Agent that is looked at.
const maxHeader = 1024

// Name is a browser and its system: codes of the lists above.
type Name struct{ Browser, System string }

// Parse names the browser and the system of a User-Agent: a code of the
// lists above, never a part of the header itself. The header is what the
// browser says of itself; it is a description, not a check.
func Parse(header string) Name {
	header = strings.ToLower(header[:min(len(header), maxHeader)])
	return Name{Browser: first(kinds, header), System: first(systems, header)}
}

// String is the form the web container sends to the core: "firefox/linux".
func (n Name) String() string { return n.Browser + "/" + n.System }

// ParseName reads the form of String. A code that is not on the lists, or
// any other text, is Other.
func ParseName(text string) Name {
	browser, system, _ := strings.Cut(text, "/")
	return Name{Browser: listed(kinds, browser), System: listed(systems, system)}
}

func listed(list []token, code string) string {
	if slices.ContainsFunc(list, func(t token) bool { return t.name == code }) {
		return code
	}
	return Other
}

func first(list []token, agent string) string {
	for _, t := range list {
		if strings.Contains(agent, t.mark) {
			return t.name
		}
	}
	return Other
}
