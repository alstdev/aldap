package webtest

import (
	"regexp"
	"strings"
)

// reVariable is a variable part of an address.
var reVariable = regexp.MustCompile(`\{[^}]*\}`)

// Route is a registered route: its method and an address it serves.
type Route struct{ Method, Path string }

// Routes returns the routes of a role from the patterns the code
// registered, with x in the place of each variable part. Every address comes
// once with every method somebody registered for it.
func Routes(patterns []string) []Route {
	out := make([]Route, 0, len(patterns))
	for _, p := range patterns {
		method, path, ok := strings.Cut(p, " ")
		if !ok {
			method, path = "GET", p
		}
		out = append(out, Route{method, reVariable.ReplaceAllString(strings.TrimSuffix(path, "{$}"), "x")})
	}
	return out
}

// reMessage is the text of a line of slog.TextHandler.
var reMessage = regexp.MustCompile(`(?m) msg=("(?:[^"\\]|\\.)*"|\S+)`)

// LogTexts counts the lines of a log of slog.TextHandler by their text.
func LogTexts(logs string) map[string]int {
	n := map[string]int{}
	for _, m := range reMessage.FindAllStringSubmatch(logs, -1) {
		n[strings.Trim(m[1], `"`)]++
	}
	return n
}
