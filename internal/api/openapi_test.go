package api_test

import (
	"bufio"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/webapi"
)

var (
	reOpenAPIPath   = regexp.MustCompile(`^  (/\S*):\s*$`)
	reOpenAPIMethod = regexp.MustCompile(`^    (get|put|post|delete|patch|head|options):`)
	reOpenAPIScope  = regexp.MustCompile(`^      x-scope:\s*(\S+)\s*$`)
	reOpenAPIPublic = regexp.MustCompile(`^      security:\s*\[\]\s*$`)
)

// openAPIOps reads "METHOD path scope" from the paths section of
// docs/openapi.yaml. The file keeps the two-space layout this parser
// expects; the project has no YAML dependency (CLAUDE.md).
func openAPIOps(t *testing.T) []string {
	t.Helper()
	f, err := os.Open("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var ops []string
	inPaths := false
	path, method, scope := "", "", ""
	public := false
	flush := func() {
		if method == "" {
			return
		}
		if public {
			scope = "public"
		}
		ops = append(ops, method+" "+path+" "+scope)
		method, scope, public = "", "", false
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if line == "paths:" {
			inPaths = true
			continue
		}
		if !inPaths {
			continue
		}
		if m := reOpenAPIPath.FindStringSubmatch(line); m != nil {
			flush()
			path = m[1]
			continue
		}
		if m := reOpenAPIMethod.FindStringSubmatch(line); m != nil {
			flush()
			method = strings.ToUpper(m[1])
			continue
		}
		if m := reOpenAPIScope.FindStringSubmatch(line); m != nil {
			scope = m[1]
		}
		if reOpenAPIPublic.MatchString(line) {
			public = true
		}
	}
	flush()
	sort.Strings(ops)
	return ops
}

// TestOpenAPIRoutes checks that the routes of the code and of
// docs/openapi.yaml match in both directions, scopes included.
func TestOpenAPIRoutes(t *testing.T) {
	spec := openAPIOps(t)
	routes := api.Routes()
	code := make([]string, 0, len(routes))
	for _, r := range routes {
		scope := r.Scope
		switch scope {
		case api.ScopePublic:
			scope = "public"
		case api.ScopeMetrics:
			scope = "status:read"
		}
		code = append(code, r.Method+" "+r.Path+" "+scope)
	}
	// The calls of the [web] listener live in the same document; their
	// scope is the role of the [[web.client]].
	for _, r := range webapi.Routes() {
		code = append(code, r.Method+" "+r.Path+" web:"+r.App)
	}
	sort.Strings(code)
	inSpec := map[string]bool{}
	for _, op := range spec {
		inSpec[op] = true
	}
	inCode := map[string]bool{}
	for _, op := range code {
		inCode[op] = true
		if !inSpec[op] {
			t.Errorf("route %q is not in docs/openapi.yaml", op)
		}
	}
	for _, op := range spec {
		if !inCode[op] {
			t.Errorf("docs/openapi.yaml operation %q has no route", op)
		}
	}
	if len(spec) != len(inSpec) {
		t.Errorf("duplicate operations in docs/openapi.yaml: %v", spec)
	}
	if len(spec) < 19 {
		t.Errorf("parsed only %d operations; layout changed?", len(spec))
	}
}

var reYAMLKey = regexp.MustCompile(`^( *)(- )?("[^"]+"|[A-Za-z0-9_$/{}.\-]+):(\s|$)`)

// TestOpenAPI_NoDuplicateKeys: no mapping of docs/openapi.yaml holds a
// key twice. A YAML reader keeps one of the two, so a schema or a path
// whose header line was lost merges silently into its neighbor.
func TestOpenAPI_NoDuplicateKeys(t *testing.T) {
	f, err := os.Open("../../docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	type level struct {
		indent int
		keys   map[string]int
	}
	var stack []level
	block := -1 // the indent of a block scalar being skipped
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if block >= 0 {
			if indent > block {
				continue
			}
			block = -1
		}
		m := reYAMLKey.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		at := indent
		if m[2] != "" {
			// A list item starts a new mapping.
			at += 2
			for len(stack) > 0 && stack[len(stack)-1].indent >= at {
				stack = stack[:len(stack)-1]
			}
			stack = append(stack, level{at, map[string]int{}})
		}
		for len(stack) > 0 && stack[len(stack)-1].indent > at {
			stack = stack[:len(stack)-1]
		}
		if len(stack) == 0 || stack[len(stack)-1].indent < at {
			stack = append(stack, level{at, map[string]int{}})
		}
		top := stack[len(stack)-1]
		if first, ok := top.keys[m[3]]; ok {
			t.Errorf("docs/openapi.yaml:%d: key %s repeats the one of line %d", n, m[3], first)
		}
		top.keys[m[3]] = n
		if v := strings.TrimSpace(line[len(m[0]):]); v == ">-" || v == ">" || v == "|" || v == "|-" {
			block = indent
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}
