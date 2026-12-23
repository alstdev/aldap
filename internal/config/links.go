package config

// This file: links whose path or query may carry a token (SPEC §31.8). The
// pages, the diagnostics and the events show the scheme and the host only.

import (
	"encoding/json"
	"net/url"
	"strings"
)

// linkPatterns are the keys, as docs/config.md names them, that hold such
// links.
var linkPatterns = []string{"vault.policy.breached_urls", "events.webhook[].url", "notify.channel[].url"}

// hiddenLink ends a link shown without its path and query.
const hiddenLink = "/…"

// IsLinkKey reports a key that holds links with tokens: key is a key of
// the configuration, its pattern or its name in the file, with or without
// the indexes of arrays.
func IsLinkKey(key string) bool {
	key = strings.ReplaceAll(stripIndexes(key), "[]", "")
	for _, p := range linkPatterns {
		if strings.ReplaceAll(p, "[]", "") == key {
			return true
		}
	}
	return false
}

// ShownLink is a link as it may be shown: the scheme and the host; what
// follows them may carry a token. ok is false for a text that is no link.
func ShownLink(link string) (shown string, ok bool) {
	u, err := url.Parse(link)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", false
	}
	if u.User == nil && u.RawQuery == "" && u.Fragment == "" && (u.Path == "" || u.Path == "/") {
		return link, true
	}
	return u.Scheme + "://" + u.Host + hiddenLink, true
}

// ShownLinks returns the JSON text of the value of key with its links as
// ShownLink shows them; the value of another key stays as it is.
func ShownLinks(key, text string) string {
	if text == "" || !holdsLinks(key) {
		return text
	}
	var v any
	if json.Unmarshal([]byte(text), &v) != nil {
		return text
	}
	b, err := json.Marshal(HideLinks(key, v))
	if err != nil {
		return text
	}
	return string(b)
}

// holdsLinks reports a key with links in its value or under it.
func holdsLinks(key string) bool {
	key = strings.ReplaceAll(stripIndexes(key), "[]", "")
	for _, p := range linkPatterns {
		if p = strings.ReplaceAll(p, "[]", ""); p == key || strings.HasPrefix(p, key+".") {
			return true
		}
	}
	return false
}

// HideLinks replaces the links in the decoded value v of key.
func HideLinks(key string, v any) any {
	switch x := v.(type) {
	case string:
		if !IsLinkKey(key) || x == "" {
			return x
		}
		if s, ok := ShownLink(x); ok {
			return s
		}
		return strings.TrimPrefix(hiddenLink, "/")
	case []any:
		for i := range x {
			x[i] = HideLinks(key, x[i])
		}
	case []map[string]any:
		for _, m := range x {
			HideLinks(key, m)
		}
	case map[string]any:
		for k, e := range x {
			x[k] = HideLinks(strings.TrimPrefix(key+"."+k, "."), e)
		}
	}
	return v
}
