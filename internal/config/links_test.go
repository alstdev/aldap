package config

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestKeepLinks: a table left with the shown form of its link keeps the
// whole one, by its name, or by its place when it has none; any other link
// stays as it was typed.
func TestKeepLinks(t *testing.T) {
	const (
		file  = `[{"name":"a","url":"https://a.example.org/T-file"},{"name":"b","url":"https://b.example.org/T-b"},{"url":"https://c.example.org/T-c"}]`
		draft = `[{"name":"a","url":"https://a.example.org/T-draft"}]`
	)
	for name, tc := range map[string]struct {
		key, text string
		from      []string
		want      []string
	}{
		"first of the draft":  {"events.webhook", `[{"name":"a","url":"https://a.example.org/…"}]`, []string{draft, file}, []string{"https://a.example.org/T-draft"}},
		"then of the file":    {"events.webhook", `[{"name":"b","url":"https://b.example.org/…"}]`, []string{draft, file}, []string{"https://b.example.org/T-b"}},
		"another order":       {"notify.channel", `[{"name":"b","url":"https://b.example.org/…"},{"name":"a","url":"https://a.example.org/…"}]`, []string{file}, []string{"https://b.example.org/T-b", "https://a.example.org/T-file"}},
		"escaped sign":        {"notify.channel", `[{"name":"a","url":"https://a.example.org/\u2026"}]`, []string{file}, []string{"https://a.example.org/T-file"}},
		"no name, same place": {"events.webhook", `[{"name":"a","url":"https://x.example.org/1"},{"name":"b","url":"https://x.example.org/2"},{"url":"https://c.example.org/…"}]`, []string{file}, []string{"https://x.example.org/1", "https://x.example.org/2", "https://c.example.org/T-c"}},
		"no name elsewhere":   {"events.webhook", `[{"url":"https://c.example.org/…"}]`, []string{file}, []string{"https://c.example.org/…"}},
		"another host":        {"events.webhook", `[{"name":"a","url":"https://b.example.org/…"}]`, []string{draft, file}, []string{"https://b.example.org/…"}},
		"another name":        {"events.webhook", `[{"name":"c","url":"https://a.example.org/…"}]`, []string{draft, file}, []string{"https://a.example.org/…"}},
		"a whole link":        {"events.webhook", `[{"name":"a","url":"https://a.example.org/new"}]`, []string{draft, file}, []string{"https://a.example.org/new"}},
		"a shortened source":  {"events.webhook", `[{"name":"a","url":"https://a.example.org/…"}]`, []string{`[{"name":"a","url":"https://a.example.org/…"}]`, file}, []string{"https://a.example.org/T-file"}},
		"nothing before":      {"events.webhook", `[{"name":"a","url":"https://a.example.org/…"}]`, []string{"", "null", "not JSON"}, []string{"https://a.example.org/…"}},
		"another key":         {"vault.app", `[{"name":"a","url":"https://a.example.org/…"}]`, []string{file}, []string{"https://a.example.org/…"}},
	} {
		var got []struct {
			URL string `json:"url"`
		}
		text := KeepLinks(tc.key, tc.text, tc.from...)
		if err := json.Unmarshal([]byte(text), &got); err != nil || len(got) != len(tc.want) {
			t.Errorf("%s: %s, %v", name, text, err)
			continue
		}
		for i, w := range tc.want {
			if got[i].URL != w {
				t.Errorf("%s: link %d is %s, want %s", name, i, got[i].URL, w)
			}
		}
	}
	for _, text := range []string{"", "…", `"…"`, `{"url":"https://a.example.org/…"}`} {
		if got := KeepLinks("events.webhook", text, file); got != text {
			t.Errorf("KeepLinks(%q) = %q", text, got)
		}
	}
}

// TestShortenedLinkRefused: a link in its shown form is no address to send
// to, in the file and in the console alike, and the finding does not quote
// a link, which may hold a token.
func TestShortenedLinkRefused(t *testing.T) {
	for raw, want := range map[string]string{
		"https://hooks.example.org/…":          "shortened link",
		"https://hooks.example.org/T-secret/…": "shortened link",
		"ftp://hooks.example.org/T-secret":     "http(s) URL",
		"https://hooks.example.org/T-secret":   "",
	} {
		rep := &Report{}
		checkHTTPURL(rep, "events.webhook[0].url", raw)
		switch {
		case want == "" && len(rep.Errors) != 0:
			t.Errorf("%s: %v", raw, rep.Errors)
		case want != "" && (len(rep.Errors) != 1 || !strings.Contains(rep.Errors[0].Msg, want)):
			t.Errorf("%s: %v, want %q", raw, rep.Errors, want)
		case want != "" && strings.Contains(rep.Errors[0].String(), "T-secret"):
			t.Errorf("the finding shows the link: %v", rep.Errors)
		}
	}
}
