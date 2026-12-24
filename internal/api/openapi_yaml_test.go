package api_test

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// yamlLines checks the part of YAML docs/openapi.yaml is written in: block
// mappings and lists whose values are plain, quoted, literal (| and >) or
// flow ({}, []) and end on their line. It is no parser: it refuses what a
// parser would refuse there (the project has no YAML dependency).
func yamlLines(doc string) error {
	block := -1 // the indent of the key of a literal being skipped
	for n, line := range strings.Split(doc, "\n") {
		text := strings.TrimLeft(line, " ")
		indent := len(line) - len(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if block >= 0 && indent > block {
			continue
		}
		block = -1
		if strings.ContainsRune(line, '\t') {
			return fmt.Errorf("line %d: a tab", n+1)
		}
		for strings.HasPrefix(text, "- ") {
			text = strings.TrimLeft(text[2:], " ")
		}
		value := text
		if key, rest, ok := yamlKey(text); ok {
			if key == "" {
				return fmt.Errorf("line %d: an empty key", n+1)
			}
			value = strings.TrimSpace(rest)
		}
		if value == "|" || value == ">" || value == "|-" || value == ">-" {
			block = indent
			continue
		}
		rest, err := yamlValue(value, false)
		if err == nil && strings.TrimSpace(rest) != "" && !strings.HasPrefix(rest, " #") {
			err = fmt.Errorf("text after the value: %.40q", rest)
		}
		if err != nil {
			return fmt.Errorf("line %d: %w", n+1, err)
		}
	}
	return nil
}

// yamlKey splits "key: value" or "key:"; ok is false for a value alone.
func yamlKey(s string) (key, rest string, ok bool) {
	if strings.HasPrefix(s, `"`) || strings.HasPrefix(s, "'") {
		end := strings.IndexByte(s[1:], s[0]) + 2
		if end >= 2 && end < len(s) && s[end] == ':' {
			return s[:end], s[end+1:], true
		}
		return "", s, false
	}
	if strings.HasPrefix(s, "{") || strings.HasPrefix(s, "[") {
		return "", s, false
	}
	if i := strings.Index(s, ": "); i >= 0 {
		return s[:i], s[i+2:], true
	}
	if k, ok := strings.CutSuffix(s, ":"); ok {
		return k, "", true
	}
	return "", s, false
}

var errOpen = errors.New("a bracket or a quote without its end")

// yamlValue reads one value and returns what follows it; flow is inside of
// {} or [].
func yamlValue(s string, flow bool) (string, error) {
	switch {
	case s == "":
		return "", nil
	case s[0] == '"' || s[0] == '\'':
		for i := 1; i < len(s); i++ {
			switch {
			case s[i] == '\\' && s[0] == '"':
				i++
			case s[i] == s[0]:
				return s[i+1:], nil
			}
		}
		return "", errOpen
	case s[0] == '{' || s[0] == '[':
		return yamlFlow(s)
	case strings.ContainsRune("&*!|>%@`,]}#", rune(s[0])):
		return "", fmt.Errorf("a plain value starts with %q", s[0])
	}
	end := len(s)
	if flow {
		if i := strings.IndexAny(s, ",{}[]"); i >= 0 {
			end = i
		}
	}
	if i := strings.Index(s, " #"); i >= 0 && i < end {
		end = i
	}
	if v := s[:end]; strings.Contains(v, ": ") || strings.HasSuffix(v, ":") {
		return "", fmt.Errorf("a plain value with a colon: %.60q", v)
	}
	return s[end:], nil
}

func yamlFlow(s string) (rest string, err error) {
	closing := map[byte]byte{'{': '}', '[': ']'}[s[0]]
	mapping := s[0] == '{'
	s = strings.TrimLeft(s[1:], " ")
	for {
		if s == "" {
			return "", errOpen
		}
		if s[0] == closing {
			return s[1:], nil
		}
		if mapping {
			key, after, ok := yamlKey(s)
			if !ok || strings.ContainsAny(strings.Trim(key, `"'`), "{}[],") && key[0] != '"' {
				return "", fmt.Errorf("no key at %.40q", s)
			}
			s = strings.TrimLeft(after, " ")
		}
		if s, err = yamlValue(s, true); err != nil {
			return "", err
		}
		s = strings.TrimLeft(s, " ")
		switch {
		case s == "":
			return "", errOpen
		case s[0] == ',':
			s = strings.TrimLeft(s[1:], " ")
		case s[0] != closing:
			return "", fmt.Errorf("no comma at %.40q", s)
		}
	}
}

// TestOpenAPI_YAML: docs/openapi.yaml is YAML a program can read.
func TestOpenAPI_YAML(t *testing.T) {
	b, err := os.ReadFile("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := yamlLines(string(b)); err != nil {
		t.Error(err)
	}
	for _, good := range []string{
		"a: b\n", "a:\n  - b\n  - c: d\n", "a: |\n  x: y: z\n  {\nb: c\n", "a: { b: \"c: d\", e: [f, 'g'], h: { i: j } }\n", "\"200\": { $ref: \"#/x\" }\n", "a: b # c: d\n", "a: http://b.example.org\n", "a: []\n",
	} {
		if err := yamlLines(good); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{
		"a: b: c\n", "a: the state: gone\n", "a: { b: c\n", "a: { b: c } d\n", "a: \"b\n", "a: [b, c\n", "a: { b: c: d }\n", "a: { b }}\n", "a:\n\tb: c\n", "a: `b`\n", "a: { b: \"c\" d }\n",
	} {
		if yamlLines(bad) == nil {
			t.Errorf("%q passes", bad)
		}
	}
}
