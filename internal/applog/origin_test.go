package applog

// This file: where the values of the log come from.

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// origins are the fields and methods whose values come from an entry of a
// directory, from a request or from the record of a person. What the log
// writes of them belongs under an attribute of Personal or into a Person.
var origins = []string{
	"upstream.Entry.DN", "upstream.Entry.First", "upstream.Entry.Get", "upstream.Entry.Attrs",
	"dirstate.Account.DN", "dirstate.Account.SAM", "dirstate.Account.UPN",
	"directory.User.DN", "directory.User.UID", "directory.User.CN", "directory.User.SN", "directory.User.GivenName", "directory.User.DisplayName", "directory.User.Mail",
	"profile.Leaf.Name", "profile.BindName.Account", "profile.BindName.Upstream",
	"listener.Conn.ClientIP", "listener.SearchRequest.Base", "listener.bindRequest.Name",
	"ids.BindObs.Account", "ids.BindObs.IP", "ids.SearchObs.Account", "ids.SearchObs.IP", "ids.SearchObs.Base", "ids.SearchObs.FilterNorm", "ids.SearchObs.Attrs",
	"events.Event.Account", "events.Event.ClientIP", "events.Event.Data",
}

// ofRequest are the parts of a request of the web that a browser fills in.
var ofRequest = []string{"RemoteAddr", "Header", "Form", "PostForm", "FormValue", "PostFormValue", "PathValue", "UserAgent", "Cookie", "URL"}

// cleared are the attributes with such a value that names nobody, with the
// reason.
var cleared = map[string]string{
	"path = r.URL.Path":                   "shortened to the page or the call",
	"proxy = client.String()":             "the address of a proxy of trusted_proxies",
	"address = client.String()":           "the address of a proxy of trusted_proxies",
	"proxy_ip = proxyIP":                  "the address of a proxy",
	"proxy_ip = peerIP":                   "the address of a proxy",
	"directory_dn = r.Entries[0].DN":      "the base of a source of a profile, as the directory spells it",
	`groups = strings.Join(groups, "; ")`: "the groups of the service account",
}

// maxSteps bounds how far a value is followed: a value that is only looked
// up by a name is not the name.
const maxSteps = 5

// source is the code of the programs that write the log, with its types.
type source struct {
	set  *token.FileSet
	pkgs map[string]*types.Package
	code map[string][]*ast.File
	info types.Info
	// from are the expressions a variable, a parameter or the result of a
	// function takes its value from.
	from map[types.Object][]ast.Expr
	// params are the parameters and the receivers.
	params map[types.Object]bool
}

// readSource reads the two programs that write the log and every package of
// internal.
func readSource(t *testing.T) *source {
	t.Helper()
	s := &source{set: token.NewFileSet(), pkgs: map[string]*types.Package{}, code: map[string][]*ast.File{}, from: map[types.Object][]ast.Expr{}, params: map[types.Object]bool{},
		info: types.Info{Defs: map[*ast.Ident]types.Object{}, Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}, Types: map[ast.Expr]types.TypeAndValue{}}}
	roots := []string{"aldap/cmd/aldap", "aldap/cmd/aldap-web"}
	if err := filepath.WalkDir("..", func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && path != ".." && d.Name() != "testdata" {
			roots = append(roots, "aldap/internal/"+strings.TrimPrefix(filepath.ToSlash(path), "../"))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for _, r := range roots {
		if _, err := s.Import(r); err != nil {
			t.Fatal(err)
		}
	}
	for _, files := range s.code {
		for _, f := range files {
			ast.Inspect(f, s.note)
		}
	}
	return s
}

// Import implements types.Importer. Only the packages of the module are
// read: the types of the others stay unknown, and what is wrong with the
// code because of it is no matter here.
func (s *source) Import(path string) (*types.Package, error) {
	if p := s.pkgs[path]; p != nil {
		return p, nil
	}
	rest, own := strings.CutPrefix(path, "aldap/")
	if !own {
		p := types.NewPackage(path, path[strings.LastIndex(path, "/")+1:])
		p.MarkComplete()
		s.pkgs[path] = p
		return p, nil
	}
	dir := filepath.Join("..", "..", filepath.FromSlash(rest))
	list, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []*ast.File
	for _, e := range list {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if ok, err := build.Default.MatchFile(dir, name); err != nil || !ok {
			continue
		}
		f, err := parser.ParseFile(s.set, filepath.Join(dir, name), nil, 0)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	c := types.Config{Importer: s, FakeImportC: true, Error: func(error) {}}
	p, _ := c.Check(path, s.set, files, &s.info) // an error tells of the types of other modules, which are unknown here
	s.pkgs[path], s.code[path] = p, files
	return p, nil
}

// object is what a name stands for.
func (s *source) object(e ast.Expr) types.Object {
	switch x := ast.Unparen(e).(type) {
	case *ast.Ident:
		if o := s.info.Defs[x]; o != nil {
			return o
		}
		return s.info.Uses[x]
	case *ast.SelectorExpr:
		return s.info.Uses[x.Sel]
	case *ast.IndexExpr:
		return s.object(x.X)
	}
	return nil
}

func (s *source) add(o types.Object, e ast.Expr) {
	if o != nil {
		s.from[o] = append(s.from[o], e)
	}
}

// note keeps where the variables, parameters and results of n get their
// values from.
func (s *source) note(n ast.Node) bool {
	switch x := n.(type) {
	case *ast.AssignStmt:
		for i, l := range x.Lhs {
			s.add(s.object(l), x.Rhs[min(i, len(x.Rhs)-1)])
		}
	case *ast.ValueSpec:
		for i, name := range x.Names {
			if len(x.Values) > 0 {
				s.add(s.info.Defs[name], x.Values[min(i, len(x.Values)-1)])
			}
		}
	case *ast.RangeStmt:
		if x.Value != nil {
			s.add(s.object(x.Value), x.X)
		}
	case *ast.CallExpr:
		if fn, ok := s.object(x.Fun).(*types.Func); ok {
			p := fn.Signature().Params()
			for i, a := range x.Args {
				if j := min(i, p.Len()-1); j >= 0 {
					s.add(p.At(j), a)
				}
			}
		}
	case *ast.FuncType:
		s.noteParams(x.Params)
	case *ast.FuncDecl:
		s.noteParams(x.Recv)
		if fn := s.info.Defs[x.Name]; fn != nil && x.Body != nil {
			ast.Inspect(x.Body, func(m ast.Node) bool {
				if r, ok := m.(*ast.ReturnStmt); ok {
					for _, e := range r.Results {
						s.add(fn, e)
					}
				}
				_, inner := m.(*ast.FuncLit)
				return !inner
			})
		}
	}
	return true
}

func (s *source) noteParams(l *ast.FieldList) {
	if l == nil {
		return
	}
	for _, f := range l.List {
		for _, name := range f.Names {
			s.params[s.info.Defs[name]] = true
		}
	}
}

// textless reports whether nothing of the value o is followed: a number,
// true or false, an error, whose text goes through Text, and a structure of
// the module, whose fields are followed where they are read.
func textless(o types.Object) bool {
	v, ok := o.(*types.Var)
	if !ok || v.Type() == nil {
		return false
	}
	switch t := v.Type().Underlying().(type) {
	case *types.Basic:
		return t.Info()&(types.IsNumeric|types.IsBoolean) != 0
	case *types.Struct:
		return owner(v.Type()) != ""
	case *types.Pointer:
		return owner(t) != ""
	}
	return v.Type().String() == "error"
}

// owner is the name of a structure of the module with its package.
func owner(t types.Type) string {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	if !ok || n.Obj().Pkg() == nil || !strings.HasPrefix(n.Obj().Pkg().Path(), "aldap/") {
		return ""
	}
	return n.Obj().Pkg().Name() + "." + n.Obj().Name()
}

// member is the name of a field or a method with its type.
func (s *source) member(x *ast.SelectorExpr) string {
	if sel := s.info.Selections[x]; sel != nil && owner(sel.Recv()) != "" {
		return owner(sel.Recv()) + "." + x.Sel.Name
	}
	return ""
}

// origin follows the value of e to one of origins or ofRequest; "" when it
// comes from none. seen are the names followed already; inside tells that e
// stands in a function that gave the value: its parameters are the
// arguments, which were followed at the call.
func (s *source) origin(e ast.Expr, seen map[types.Object]bool, steps int, inside bool) string {
	found := ""
	follow := func(o types.Object) {
		if o == nil || seen[o] || textless(o) || inside && s.params[o] || steps == maxSteps {
			return
		}
		seen[o] = true
		_, fn := o.(*types.Func)
		for _, r := range s.from[o] {
			if found == "" {
				found = s.origin(r, seen, steps+1, inside || fn)
			}
		}
	}
	if t := s.info.Types[e].Type; steps == 0 && t != nil && slices.ContainsFunc(origins, func(o string) bool { return strings.HasPrefix(o, owner(t)+".") }) {
		return owner(t) // all of it
	}
	ast.Inspect(e, func(n ast.Node) bool {
		if found != "" {
			return false
		}
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.CallExpr:
			if name := calls(x.Fun); name == "len" || name == "applog.Person" {
				return false
			}
		case *ast.SelectorExpr:
			o := s.info.Uses[x.Sel]
			if o == nil {
				if slices.Contains(ofRequest, x.Sel.Name) {
					found = "request." + x.Sel.Name
				}
				return found == ""
			}
			if m := s.member(x); slices.Contains(origins, m) {
				found = m
				return false
			}
			if v, ok := o.(*types.Var); ok && v.IsField() {
				return false // the field alone, not all of the structure
			}
			follow(o)
		case *ast.Ident:
			follow(s.info.Uses[x])
		}
		return true
	})
	return found
}

// calls is the name of a function in a call.
func calls(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if p, ok := x.X.(*ast.Ident); ok {
			return p.Name + "." + x.Sel.Name
		}
	}
	return ""
}

// attribute is one name of the log with its value.
type attribute struct {
	key   string
	value ast.Expr
}

// attributes are the pairs of the arguments of a line: those written in the
// call and those put into a list before it.
func (s *source) attributes(args []ast.Expr, list bool) []attribute {
	if list && len(args) > 0 {
		last := args[len(args)-1]
		args = args[:len(args)-1]
		for _, e := range append(s.from[s.object(last)], last) {
			switch x := e.(type) {
			case *ast.CompositeLit:
				args = append(args, x.Elts...)
			case *ast.CallExpr:
				if calls(x.Fun) == "append" {
					args = append(args, x.Args[1:]...)
				}
			}
		}
	}
	var out []attribute
	for i := 0; i+1 < len(args); i += 2 {
		lit, ok := args[i].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return out
		}
		key, err := strconv.Unquote(lit.Value)
		if err != nil {
			return out
		}
		out = append(out, attribute{key: key, value: args[i+1]})
	}
	return out
}

// lines calls f for every line of the log in the code.
func (s *source) lines(f func(pos token.Pos, msg ast.Expr, attrs []attribute)) {
	for _, files := range s.code {
		for _, file := range files {
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				first, ok := methods[sel.Sel.Name]
				if !ok || len(call.Args) < first || s.info.Selections[sel] != nil {
					return true
				}
				var msg ast.Expr
				if first > 0 {
					msg = call.Args[first-1]
				}
				f(call.Pos(), msg, s.attributes(call.Args[first:], call.Ellipsis.IsValid()))
				return true
			})
		}
	}
}

// TestAttributes_AllKnown reads the code of the programs that write the log:
// every attribute is either technical or left out.
func TestAttributes_AllKnown(t *testing.T) {
	t.Parallel()
	s := readSource(t)
	found := map[string]token.Pos{}
	s.lines(func(_ token.Pos, _ ast.Expr, attrs []attribute) {
		for _, a := range attrs {
			found[a.key] = a.value.Pos()
		}
	})
	if len(found) < 100 {
		t.Fatalf("only %d attributes found: the test does not see the calls", len(found))
	}
	for key, at := range found {
		if !slices.Contains(technical, key) && !slices.Contains(Personal, key) {
			t.Errorf("%s: the attribute %q is neither technical nor personal", s.set.Position(at), key)
		}
	}
	for _, key := range slices.Concat(technical, Personal) {
		if found[key] == 0 {
			t.Errorf("no call has the attribute %q", key)
		}
	}
}

// TestAttributes_Origin (N112): no technical attribute and no text of a line
// has a value of an entry of a directory, of a request or of the record of a
// person, whatever the attribute is called.
func TestAttributes_Origin(t *testing.T) {
	t.Parallel()
	s := readSource(t)
	personal, used := 0, map[string]bool{}
	s.lines(func(pos token.Pos, msg ast.Expr, attrs []attribute) {
		if msg != nil {
			if from := s.origin(msg, map[types.Object]bool{}, 0, false); from != "" {
				t.Errorf("%s: the text of the line has a value of %s", s.set.Position(pos), from)
			}
		}
		for _, a := range attrs {
			from := s.origin(a.value, map[types.Object]bool{}, 0, false)
			if from == "" || a.key == "err" { // an error goes through Text
				continue
			}
			as := a.key + " = " + types.ExprString(a.value)
			switch {
			case slices.Contains(Personal, a.key):
				personal++
			case cleared[as] != "":
				used[as] = true
			default:
				t.Errorf("%s: %s is a value of %s: put the attribute into Personal or the value into a Person", s.set.Position(a.value.Pos()), as, from)
			}
		}
	})
	if personal < 10 {
		t.Errorf("only %d personal attributes have a known origin: the test does not follow the values", personal)
	}
	for as := range cleared {
		if !used[as] {
			t.Errorf("no line has %s", as)
		}
	}
	for _, o := range origins {
		if !s.has(o) {
			t.Errorf("the code has no %s", o)
		}
	}
}

// verb is a verb of a format.
var verb = regexp.MustCompile(`%[-+# 0-9.]*[a-zA-Z]`)

// otherwise are the errors whose values the test does not know the form of.
var otherwise = []string{
	"dn: at %d: %s: %w",         // errf: its texts quote what follows «after» and «attribute type»
	"disabled_filter on %s: %w", // a DN
}

// TestErrors_NameNobody (N112): an error made with a value of an entry of a
// directory leaves its name out of the log.
func TestErrors_NameNobody(t *testing.T) {
	t.Parallel()
	s := readSource(t)
	n := 0
	for _, files := range s.code {
		for _, file := range files {
			ast.Inspect(file, func(x ast.Node) bool {
				call, ok := x.(*ast.CallExpr)
				if !ok || calls(call.Fun) != "fmt.Errorf" {
					return true
				}
				lit, ok := call.Args[0].(*ast.BasicLit)
				if !ok {
					return true
				}
				format, err := strconv.Unquote(lit.Value)
				if err != nil || slices.Contains(otherwise, format) {
					return true
				}
				named, i := false, 0
				text := verb.ReplaceAllStringFunc(format, func(v string) string {
					i++
					if i >= len(call.Args) {
						return v
					}
					from := s.origin(call.Args[i], map[types.Object]bool{}, 0, false)
					if from == "" || strings.HasPrefix(from, "request.") {
						return "x"
					}
					named = true
					value := "Ivan Petrenko"
					if strings.HasSuffix(from, ".DN") {
						value = "CN=Ivan Petrenko,OU=People,DC=example,DC=org"
					}
					if strings.HasSuffix(v, "q") {
						value = strconv.Quote(value)
					}
					return value
				})
				if !named {
					return true
				}
				n++
				if got := Text(text); strings.Contains(got, "Ivan") || strings.Contains(got, "Petrenko") {
					t.Errorf("%s: the log would have the name: %s", s.set.Position(call.Pos()), got)
				}
				return true
			})
		}
	}
	if n < 10 {
		t.Errorf("only %d errors with a name found: the test does not follow the values", n)
	}
}

// has reports whether the code has the field or method named like in
// origins.
func (s *source) has(name string) bool {
	part := strings.Split(name, ".")
	for _, p := range s.pkgs {
		if p == nil || p.Name() != part[0] || !strings.HasPrefix(p.Path(), "aldap/") {
			continue
		}
		tn := p.Scope().Lookup(part[1])
		if tn == nil {
			continue
		}
		if o, _, _ := types.LookupFieldOrMethod(types.NewPointer(tn.Type()), true, p, part[2]); o != nil {
			return true
		}
	}
	return false
}
