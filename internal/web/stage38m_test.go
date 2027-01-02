package web

// This file: the headers that forbid what no page needs and the lines of the
// log anybody can cause (SPEC §49.3, §49.4; TESTING 650-652, 655).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"go/types"
	"io"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"aldap/internal/applog"
)

// logged is a line of the log as the container writes it.
type logged map[string]any

// logServer is a server that writes its log as cmd/aldap-web does, with a
// clock the test moves.
type logServer struct {
	*testServer
	out *bytes.Buffer
	now time.Time
}

func newLogServer(t *testing.T, edit func(c *Config)) *logServer {
	t.Helper()
	cfg := validConfig()
	edit(&cfg)
	ls := &logServer{testServer: &testServer{app: &seen{}}, out: &bytes.Buffer{}, now: time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)}
	srv, err := NewServer(Options{Config: cfg, App: ls.app, Now: func() time.Time { return ls.now },
		Logger: applog.New(ls.out, applog.Settings{JSON: true}, nil).Logger()})
	if err != nil {
		t.Fatal(err)
	}
	ls.Server = srv
	return ls
}

// lines returns the lines written since the last call, by their text.
func (ls *logServer) lines(t *testing.T) map[string][]logged {
	t.Helper()
	out := map[string][]logged{}
	for line := range strings.Lines(ls.out.String()) {
		var m logged
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		text := fmt.Sprint(m["msg"])
		out[text] = append(out[text], m)
	}
	ls.out.Reset()
	return out
}

// TestLog_Flood is TESTING.md 655: a thousand requests of each kind within a
// minute give one line of it; the line of the next minute says exactly how
// many were left out. No line has the address of the client.
func TestLog_Flood(t *testing.T) {
	t.Parallel()
	const flood = 1000
	form := func(h map[string]string) request {
		return request{method: http.MethodPost, remote: proxyPeer, target: "/form", header: h}
	}
	for name, tc := range map[string]struct {
		edit  func(c *Config)
		kinds map[string]request
	}{
		"own TLS": {func(c *Config) { c.TrustedProxies = []string{"192.0.2.10"} }, map[string]request{
			"request with a Host outside allowed_hosts":                           {host: "evil.example.org"},
			"form from another origin refused":                                    {method: http.MethodPost, header: map[string]string{"Origin": "https://evil.example.org"}},
			"form refused: the proxy of trusted_proxies sends no X-Forwarded-For": form(map[string]string{"Sec-Fetch-Site": "same-origin"}),
			"the address of a person is not known: only an address of trusted_proxies arrived, and everybody behind it shares one limit of failed sign-ins; " +
				"let that proxy send X-Forwarded-For, or take its address out of trusted_proxies": form(map[string]string{"Sec-Fetch-Site": "same-origin", "X-Forwarded-For": "192.0.2.10"}),
			"request handler failed": {target: "/panic"},
		}},
		"behind a proxy": {behindProxy, map[string]request{
			"request without TLS from an address outside trusted_proxies": {},
		}},
	} {
		ls := newLogServer(t, tc.edit)
		for minute, want := range []any{nil, float64(flood - 1), float64(flood - 1)} {
			for i := range flood {
				if i == flood/2 {
					ls.now = ls.now.Add(59 * time.Second)
				}
				for _, q := range tc.kinds {
					ls.do(q)
				}
			}
			ls.now = ls.now.Add(time.Second)
			if out := ls.out.String(); strings.Contains(out, "203.0.113.7") {
				t.Fatalf("%s: a line has the address of the client:\n%s", name, out)
			}
			got := ls.lines(t)
			if len(got) != len(tc.kinds) {
				t.Errorf("%s, minute %d: %d kinds of lines, want %d", name, minute, len(got), len(tc.kinds))
			}
			for text := range tc.kinds {
				if l := got[text]; len(l) != 1 || l[0]["suppressed"] != want {
					t.Errorf("%s, minute %d: %q: %d lines, want one with suppressed = %v: %.300v", name, minute, text, len(l), want, l)
				}
			}
		}
	}
}

// limitedLines are the lines of the web container that go through
// applog.EveryMinute: every one a request without a session can cause, and
// the rest of the user page.
var limitedLines = []string{
	// The checks of the server.
	"request with a Host outside allowed_hosts",
	"request without TLS from an address outside trusted_proxies",
	"form from another origin refused",
	"form refused: the proxy of trusted_proxies sends no X-Forwarded-For",
	"the address of a person is not known: only an address of trusted_proxies arrived, and everybody behind it shares one limit of failed sign-ins; " +
		"let that proxy send X-Forwarded-For, or take its address out of trusted_proxies",
	"request handler failed",
	// The pages of both roles.
	"page not found", "page not rendered", "text missing in the catalog",
	"the core did not serve a call", "call of the core failed",
	"sign-in not checked", "sign-out not confirmed by the core",
	// The user page.
	"the core did not describe the user page", "link not checked", "work password not checked", "2FA secret not shown",
	"the description of the application not built", "copy of data not handed over",
	// The console.
	"the core did not say who can sign in", "the core did not serve a call of the script", "admin panel link not checked",
	"QR code of a 2FA secret not drawn",
}

// otherLines are the lines nobody without a session can cause, with what
// keeps them so.
var otherLines = map[string]string{
	// cmd/aldap-web: once, while the program starts or ends.
	"token of the web client":              "start",
	"token of the web client not read":     "start",
	"token of the web client is too short": "start",
	"core_ca_file not read":                "start",
	"client of the core not created":       "start",
	`role.title + " not built"`:            "start",
	"hsts_include_subdomains is off: browsers accept plain HTTP for the names below that of the page":                                                                       "start",
	"trusted_proxies holds a network: every address in it is taken for a proxy and may name any address of a browser; name the addresses of the reverse proxies one by one": "start",
	"server not built":             "start",
	"listener not opened":          "start",
	"the core does not answer yet": "start",
	`role.title + " started"`:      "start",
	"server stopped":               "end",
	`role.title + " stopped"`:      "end",
	"outgoing connections are not limited: this container can reach whatever its network can": "start",
	"outgoing connections are limited in part":                                                "start",
	"outgoing connections are limited to the port of the core":                                "start",
	// The console: after the core confirmed the session of the request.
	"held update not read":                                          "session",
	"admin panel sign-in of the card not read":                      "session",
	"applications not read for the list of the age of passwords":    "session",
	"applications not read for the list of the lock for inactivity": "session",
	"state of the lists of breached passwords not read":             "session",
	"the log of the card is not read":                               "session",
	// Below the level of the log of the container, which has no setting.
	"web: answer to the script not written": "debug",
}

// sources calls f for every file of the web container that is not a test.
func sources(t *testing.T, f func(name string, set *gotoken.FileSet, file *ast.File)) {
	t.Helper()
	n := 0
	for _, dir := range []string{".", filepath.Join("..", "..", "cmd", "aldap-web")} {
		err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") || strings.HasPrefix(name, "webtest") {
				return err
			}
			set := gotoken.NewFileSet()
			file, err := parser.ParseFile(set, name, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			n++
			f(name, set, file)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if n < 60 {
		t.Fatalf("only %d files read", n)
	}
}

// textOf is the constant text of e; false: it is no constant.
func textOf(e ast.Expr) (string, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		s, err := strconv.Unquote(x.Value)
		return s, err == nil && x.Kind == gotoken.STRING
	case *ast.BinaryExpr:
		a, ok := textOf(x.X)
		b, ok2 := textOf(x.Y)
		if ok && ok2 && x.Op == gotoken.ADD {
			return a + b, true
		}
	}
	return types.ExprString(e), false
}

// TestLog_EveryLine is TESTING.md 655: every line of the log in the code of
// the web container is named here. A new one goes through the limit, or into
// otherLines with the reason nobody without a session can cause it.
func TestLog_EveryLine(t *testing.T) {
	t.Parallel()
	first := map[string]int{"Debug": 0, "Info": 0, "Warn": 0, "Error": 0, "DebugContext": 1, "InfoContext": 1, "WarnContext": 1, "ErrorContext": 1, "Log": 2, "LogAttrs": 2}
	limited, other := map[string]bool{}, map[string]bool{}
	errorLogs, logs := 0, 0
	sources(t, func(name string, set *gotoken.FileSet, file *ast.File) {
		// Only the command itself knows the streams of the process.
		command := strings.Contains(filepath.ToSlash(name), "cmd/aldap-web/")
		for _, imp := range file.Imports {
			if imp.Path.Value == `"log"` {
				t.Errorf("%s writes past the log of the container", name)
			}
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				if s := types.ExprString(x); !command && (s == "os.Stderr" || s == "os.Stdout") {
					t.Errorf("%s: %s is past the log of the container", set.Position(x.Pos()), s)
				}
			case *ast.CompositeLit:
				// Without an ErrorLog net/http writes the address of every
				// failed connection to the standard error.
				if types.ExprString(x.Type) != "http.Server" {
					break
				}
				errorLogs++
				if !slices.ContainsFunc(x.Elts, func(e ast.Expr) bool {
					kv, ok := e.(*ast.KeyValueExpr)
					return ok && types.ExprString(kv.Key) == "ErrorLog" && types.ExprString(kv.Value) == "slog.NewLogLogger(s.log.Handler(), slog.LevelDebug)"
				}) {
					t.Errorf("%s: the messages of net/http go past the log of the container", set.Position(x.Pos()))
				}
			}
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			at, from := set.Position(call.Pos()), types.ExprString(sel.X)
			switch {
			case from == "fmt" && strings.HasPrefix(sel.Sel.Name, "Print"), from == "slog" && sel.Sel.Name == "SetDefault":
				t.Errorf("%s: writes past the log of the container", at)
			case from == "slog" && sel.Sel.Name == "NewLogLogger":
				// The messages of net/http name the address of the client.
				if types.ExprString(call.Args[1]) != "slog.LevelDebug" {
					t.Errorf("%s: the messages of net/http have no limit", at)
				}
			case from == "ui" && sel.Sel.Name == "NewRenderer":
				if got := types.ExprString(call.Args[2]); got != "h.quiet" {
					t.Errorf("%s: the pages get the log %s, which has no limit", at, got)
				}
			case from == "applog" && sel.Sel.Name == "New":
				// With the level debug those messages are written.
				logs++
				if set, ok := call.Args[1].(*ast.CompositeLit); !ok || len(set.Elts) != 1 || types.ExprString(set.Elts[0].(*ast.KeyValueExpr).Key) != "JSON" { //nolint:forcetypeassert // a literal of a struct with names
					t.Errorf("%s: the log of the container has settings of its own", at)
				}
			}
			i, ok := first[sel.Sel.Name]
			if !ok || len(call.Args) <= i || from == "http" {
				return true
			}
			text, constant := textOf(call.Args[i])
			switch {
			case from == "quiet" || strings.HasSuffix(from, ".quiet"):
				if !constant {
					t.Errorf("%s: the text %s is no constant: each value would be a kind of its own", at, text)
				}
				if !slices.Contains(limitedLines, text) {
					t.Errorf("%s: a new line %q: name it in limitedLines", at, text)
				}
				limited[text] = true
			case otherLines[text] == "":
				t.Errorf("%s: the line %q has no limit: write it to the log of applog.EveryMinute, or say in otherLines why nobody without a session can cause it", at, text)
			default:
				other[text] = true
			}
			return true
		})
		// What is called quiet is the log of applog.EveryMinute.
		ast.Inspect(file, func(n ast.Node) bool {
			var name, value ast.Expr
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				name, value = x.Key, x.Value
			case *ast.AssignStmt:
				if len(x.Lhs) != 1 || len(x.Rhs) != 1 {
					return true
				}
				name, value = x.Lhs[0], x.Rhs[0]
			default:
				return true
			}
			to, from := types.ExprString(name), types.ExprString(value)
			if (to == "quiet" || strings.HasSuffix(to, ".quiet")) && from != "quiet" && !strings.HasPrefix(from, "applog.EveryMinute(") {
				t.Errorf("%s: %s = %s has no limit", set.Position(n.Pos()), to, from)
			}
			return true
		})
	})
	if errorLogs != 1 || logs != 1 {
		t.Errorf("%d servers and %d logs, want one of each", errorLogs, logs)
	}
	for _, text := range limitedLines {
		if !limited[text] {
			t.Errorf("no line %q goes through the limit", text)
		}
	}
	for text := range otherLines {
		if !other[text] {
			t.Errorf("no line %q", text)
		}
	}
}

// TestHeaders_OnePlace: one function sets the headers that forbid what no
// page needs, so no page replaces them, and nothing sets an Access-Control-*
// header (TESTING 652).
func TestHeaders_OnePlace(t *testing.T) {
	t.Parallel()
	found := map[string]int{}
	sources(t, func(name string, set *gotoken.FileSet, file *ast.File) {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != gotoken.STRING {
				return true
			}
			text, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			switch text = http.CanonicalHeaderKey(text); {
			case strings.Contains(text, "Access-Control-"):
				t.Errorf("%s: %s", set.Position(lit.Pos()), lit.Value)
			case text == "X-Robots-Tag", text == "Cross-Origin-Resource-Policy", text == "Permissions-Policy":
				found[text]++
				if name != "middleware.go" {
					t.Errorf("%s: %s is set apart from the other headers", set.Position(lit.Pos()), text)
				}
			}
			return true
		})
	})
	if len(found) != 3 || found["X-Robots-Tag"] != 1 || found["Cross-Origin-Resource-Policy"] != 1 || found["Permissions-Policy"] != 1 {
		t.Errorf("the headers are set %v times, want each once", found)
	}
}

// TestLibraryAnswers: what is no request gets its answer from net/http
// before the code of the container, without the headers of the pages (SPEC
// §20.3, docs/limitations.md). Such an answer is the status alone, nothing of
// a page and no cookie; the connection ends, and the log has no line of it.
func TestLibraryAnswers(t *testing.T) {
	t.Parallel()
	own := startLive(t, nil)
	behind := startLive(t, func(c *Config) { behindProxy(c); c.TrustedProxies = []string{"127.0.0.1"} })
	const head = " / HTTP/1.1\r\nHost: admin.example.org\r\n"
	for _, tc := range []struct {
		name, send, want string
		to               *live
	}{
		{"no request", "nonsense\r\n\r\n", "HTTP/1.1 400 ", behind},
		{"no Host", "GET / HTTP/1.1\r\n\r\n", "HTTP/1.1 400 ", behind},
		{"headers over the limit", "GET" + head + "X-Large: " + strings.Repeat("a", 64<<10) + "\r\n\r\n", "HTTP/1.1 431 ", behind},
		{"an unknown coding of the body", "POST" + head + "Transfer-Encoding: other\r\n\r\n", "HTTP/1.1 501 ", behind},
		{"an unknown expectation", "GET" + head + "Expect: other\r\n\r\n", "HTTP/1.1 417 ", behind},
		{"an unknown version of HTTP", "GET / HTTP/3.0\r\nHost: admin.example.org\r\n\r\n", "HTTP/1.1 505 ", behind},
		{"HTTP to the port of TLS", "GET" + head + "\r\n", "HTTP/1.0 400 ", own},
	} {
		conn, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(t.Context(), "tcp", tc.to.addr)
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// The server may answer and close before it has read everything.
		if _, err := io.WriteString(conn, tc.send); err != nil {
			t.Logf("%s: not sent whole: %v", tc.name, err)
		}
		answer, err := io.ReadAll(conn)
		if !strings.HasPrefix(string(answer), tc.want) {
			t.Errorf("%s: %q, %v, want %s", tc.name, answer, err, tc.want)
		}
		if strings.Contains(string(answer), "Set-Cookie") || strings.Contains(string(answer), "<") {
			t.Errorf("%s: more than the status: %q", tc.name, answer)
		}
		if err := conn.Close(); err != nil {
			t.Error(err)
		}
	}
	for _, l := range []*live{own, behind} {
		if logs := l.logs.String(); l.app.hits != 0 || logs != "" {
			t.Errorf("%d of these requests reached the pages; the log: %s", l.app.hits, logs)
		}
	}
}
