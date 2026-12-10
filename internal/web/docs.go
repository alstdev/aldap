package web

import (
	"fmt"
	"strings"
)

// Markers of the generated table of keys in docs/web.md.
const (
	DocsBegin = "<!-- keys:begin (generated: go test ./internal/web -run TestWebConfigDocsInSync -update) -->"
	DocsEnd   = "<!-- keys:end -->"
)

// RenderKeys renders the configuration keys as the Markdown table of
// docs/web.md.
func RenderKeys() string {
	var b strings.Builder
	b.WriteString("| Key | Variable | Type | Default | Meaning |\n|---|---|---|---|---|\n")
	for _, k := range Keys() {
		env, def := "—", "—"
		if k.Env != "" {
			env = "`" + k.Env + "`"
		}
		if k.Default != "" {
			def = "`" + k.Default + "`"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", k.Path, env, k.Type, def, k.Doc)
	}
	return b.String()
}
