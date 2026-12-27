package applog

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// technical are the attributes of the log that name nobody: what of them is
// a text goes through Text. A new attribute is put here, or into Personal
// when it names a person or the address of a client.
var technical = []string{
	"accounts", "action", "ad_data", "addr", "address", "addresses", "age_s", "anonymised", "app", "attack_id", "attempts", "attr", "attribute", "base",
	"base_url", "before", "bind_dn", "bind_kind", "blocked", "bytes", "cache", "call", "changed", "channel", "class", "conn_id", "conns", "consecutive",
	"control", "copies", "core_url", "count", "days_left", "decision", "deleted", "detail", "dir", "directory_dn", "disabled", "dn", "dns", "dropped",
	"dropped_total", "duration_ms", "earliest", "entries", "err", "event", "expired", "failures", "file", "files", "free_percent", "group", "groups",
	"half2", "host", "hour", "ips", "key", "key_exchange", "keys", "kind", "lang", "left", "level", "limit", "limited",
	"links_revoked", "listen", "listener", "locked", "locks", "log", "logs", "lost", "max", "merged", "method", "min_bytes", "moved", "msg", "network",
	"not_after", "number", "observed", "off", "oid", "op", "other", "page", "panic", "path", "pause", "percent", "port", "profile", "profiles", "proxy",
	"proxy_ip", "rdn", "rdn_attr", "reason", "reason_code", "record_file", "records", "removed", "requests", "result", "role", "schema", "scope", "seal",
	"secret", "secrets", "self", "server", "sessions", "shadow", "share_percent", "shared", "signal", "signature", "sink", "skipped", "socket", "source",
	"sources", "stack", "state", "step", "subject", "target", "time", "tls", "token_name", "transport", "type", "until", "upstream", "upstreams",
	"version", "volume", "warn_percent", "warning", "window", "without",
}

// methods are the calls that take attributes, with the place of the first.
var methods = map[string]int{"Debug": 1, "Info": 1, "Warn": 1, "Error": 1, "With": 0,
	"DebugContext": 2, "InfoContext": 2, "WarnContext": 2, "ErrorContext": 2, "Log": 3}

// TestAttributes_AllKnown reads the code of the programs that write the log:
// every attribute is either technical or left out.
func TestAttributes_AllKnown(t *testing.T) {
	found := map[string]string{}
	for _, dir := range []string{"../../cmd/aldap", "../../cmd/aldap-web", ".."} {
		if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			set := token.NewFileSet()
			f, err := parser.ParseFile(set, path, nil, 0)
			if err != nil {
				return err
			}
			ast.Inspect(f, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				first, ok := methods[sel.Sel.Name]
				if !ok || len(call.Args) <= first+1 {
					return true
				}
				for i := first; i < len(call.Args); i += 2 {
					lit, ok := call.Args[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						return true // no call of the log
					}
					key, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Error(err)
					}
					found[key] = set.Position(lit.Pos()).String()
				}
				return true
			})
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if len(found) < 100 {
		t.Fatalf("only %d attributes found: the test does not see the calls", len(found))
	}
	for key, at := range found {
		if !slices.Contains(technical, key) && !slices.Contains(Personal, key) {
			t.Errorf("%s: the attribute %q is neither technical nor personal", at, key)
		}
	}
	for _, key := range slices.Concat(technical, Personal) {
		if found[key] == "" {
			t.Errorf("no call has the attribute %q", key)
		}
	}
}
