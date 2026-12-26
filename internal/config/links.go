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

// IsHiddenLink reports a link in the form ShownLink and HideLinks show it:
// never a whole link.
func IsHiddenLink(link string) bool {
	return strings.HasSuffix(link, hiddenLink) || link == strings.TrimPrefix(hiddenLink, "/")
}

// KeepLinks puts the links of an array of tables back that were shown
// without their path (SPEC §31.8): text is the JSON text of a new value of
// key, from the values it was made of, the first that has the link wins. A
// table takes the link of the table of the same name, or of the same place
// when neither has a name, and only when its own link is exactly the shown
// form of it; every other link stays as it was typed.
func KeepLinks(key, text string, from ...string) string {
	field, ok := linkField(key)
	var want []map[string]any
	if !ok || !strings.Contains(text, "…") && !strings.Contains(text, `\u2026`) || json.Unmarshal([]byte(text), &want) != nil {
		return text
	}
	kept := false
	for i, item := range want {
		link := textOf(item, field)
		if !IsHiddenLink(link) {
			continue
		}
		for _, f := range from {
			if whole, ok := linkOf(f, field, textOf(item, "name"), i); ok {
				if shown, ok := ShownLink(whole); ok && shown == link && !IsHiddenLink(whole) {
					item[field], kept = whole, true
					break
				}
			}
		}
	}
	if !kept {
		return text
	}
	b, err := json.Marshal(want)
	if err != nil {
		return text
	}
	return string(b)
}

// linkField is the key of the links in the tables of the array key.
func linkField(key string) (string, bool) {
	for _, p := range linkPatterns {
		if array, field, ok := strings.Cut(p, "[]."); ok && array == key {
			return field, true
		}
	}
	return "", false
}

// linkOf is the link of the table with this name in the array text, or of
// the table at place i when neither has a name.
func linkOf(text, field, name string, i int) (string, bool) {
	var items []map[string]any
	if json.Unmarshal([]byte(text), &items) != nil {
		return "", false
	}
	for j, item := range items {
		if textOf(item, "name") == name && (name != "" || i == j) {
			link, ok := item[field].(string)
			return link, ok
		}
	}
	return "", false
}

// textOf is the text of a field of a table, empty when it has none.
func textOf(item map[string]any, field string) string {
	if s, ok := item[field].(string); ok {
		return s
	}
	return ""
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
