package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// docRecords are the records of the work: no test, code or build reads them,
// so a change of a record never starts the tests (SPEC §45.4).
var docRecords = []string{"docs/AUDIT.md", "docs/STATE.md", "docs/DECISIONS.md", "TASKS.md"}

// namesDocsOnly are the tests that name documents without reading them: they
// plant files with these names or ask scripts/changes.sh about the names.
var namesDocsOnly = []string{
	"TestChanges_Classify", "TestDocsReadByCodeListed", "TestDocTests_Listed", "TestChanges_DocTests", "TestCheckDocs_ProductName",
}

// docEntry is a line of the list in scripts/changes.sh: a document (a glob),
// the package of its tests and their names.
type docEntry struct {
	doc, pkg string
	run      *regexp.Regexp
}

// docEntries returns the list of scripts/changes.sh.
func docEntries(t *testing.T) []docEntry {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	out, err := exec.CommandContext(t.Context(), "bash", repoPath(t, "scripts", "changes.sh"), "--list").Output()
	if err != nil {
		t.Fatalf("changes.sh --list: %v", err)
	}
	var list []docEntry
	for l := range strings.Lines(string(out)) {
		f := strings.Fields(l)
		if len(f) == 2 && f[1] == "ci" {
			list = append(list, docEntry{doc: f[0]})
			continue
		}
		if len(f) != 3 {
			t.Fatalf("changes.sh --list: %q is not a document, a package and tests", l)
		}
		run, err := regexp.Compile("^(?:" + f[2] + ")$")
		if err != nil {
			t.Fatalf("changes.sh --list: %s: %v", f[0], err)
		}
		list = append(list, docEntry{f[0], f[1], run})
	}
	return list
}

// testsReadingDocs returns, for each package of the repository, its tests and
// the documents each of them names, itself or through the functions and
// variables of the package it uses.
func testsReadingDocs(t *testing.T) (tests map[string][]string, reads map[string]map[string][]string) {
	t.Helper()
	root := repoPath(t)
	files := map[string][]string{}
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "dist", "artifacts", "secrets", "testdata", "docs":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, "_test.go") {
			files[filepath.Dir(p)] = append(files[filepath.Dir(p)], p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	tests, reads = map[string][]string{}, map[string]map[string][]string{}
	for dir, list := range files {
		rel, _ := filepath.Rel(root, dir)
		pkg := "./" + filepath.ToSlash(rel)
		names, docs := map[string][]string{}, map[string][]string{}
		for _, p := range list {
			file, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					names[d.Name.Name] = append(names[d.Name.Name], identsOf(d.Body)...)
					docs[d.Name.Name] = append(docs[d.Name.Name], docsOf(root, d.Body)...)
					if d.Recv == nil && strings.HasPrefix(d.Name.Name, "Test") && d.Name.Name != "TestMain" {
						tests[pkg] = append(tests[pkg], d.Name.Name)
					}
				case *ast.GenDecl:
					for _, s := range d.Specs {
						v, ok := s.(*ast.ValueSpec)
						if !ok {
							continue
						}
						for _, n := range v.Names {
							names[n.Name] = append(names[n.Name], identsOf(v)...)
							docs[n.Name] = append(docs[n.Name], docsOf(root, v)...)
						}
					}
				}
			}
		}
		reads[pkg] = map[string][]string{}
		for _, test := range tests[pkg] {
			if slices.Contains(namesDocsOnly, test) {
				continue
			}
			seen, found := map[string]bool{}, map[string]bool{}
			for next := []string{test}; len(next) > 0; {
				name := next[0]
				next = next[1:]
				if seen[name] {
					continue
				}
				seen[name] = true
				for _, d := range docs[name] {
					found[d] = true
				}
				next = append(next, names[name]...)
			}
			if len(found) > 0 {
				reads[pkg][test] = slices.Sorted(maps.Keys(found))
			}
		}
	}
	return tests, reads
}

// identsOf returns the identifiers a declaration uses.
func identsOf(n ast.Node) []string {
	var out []string
	ast.Inspect(n, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			out = append(out, id.Name)
		}
		return true
	})
	return out
}

// docsOf returns the documents a declaration names: a string with the path,
// its beginning before a value that is joined to it, or the parts of a
// filepath.Join.
func docsOf(root string, n ast.Node) []string {
	var out []string
	add := func(p string) {
		p = strings.TrimLeft(p, "./")
		if p == "docs/" || !strings.HasPrefix(p, "docs/") && !strings.HasSuffix(p, ".md") {
			return
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(p))); err == nil {
			out = append(out, p)
		}
	}
	str := func(e ast.Expr) (string, bool) {
		lit, ok := e.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(lit.Value)
		return s, err == nil
	}
	ast.Inspect(n, func(n ast.Node) bool {
		switch e := n.(type) {
		case *ast.BasicLit:
			if s, ok := str(e); ok {
				add(s)
			}
		case *ast.CallExpr:
			var parts []string
			for _, a := range e.Args {
				s, ok := str(a)
				switch {
				case ok && (len(parts) > 0 || s == "docs"):
					parts = append(parts, s)
					continue
				case len(parts) == 0:
					continue
				}
				break
			}
			if len(parts) > 1 {
				add(path.Join(parts...))
			}
		}
		return true
	})
	return out
}

// listed says whether the list of scripts/changes.sh runs this test when this
// document changes.
func listed(list []docEntry, doc, pkg, test string) bool {
	return slices.ContainsFunc(list, func(e docEntry) bool {
		// The glob of scripts/changes.sh matches the directories below too; a
		// test may name the directory alone, before a value.
		dir, below := strings.CutSuffix(e.doc, "/*")
		if doc != e.doc && (!below || !strings.HasPrefix(doc+"/", dir+"/")) {
			return false
		}
		return e.run == nil || e.pkg == pkg && e.run.MatchString(test)
	})
}

// TestDocTests_Listed (scenarios 507, 508): the list of scripts/changes.sh
// names every test that reads a document, every document of the list has a
// test that reads it, and no record is in the list or read by a test.
func TestDocTests_Listed(t *testing.T) {
	list := docEntries(t)
	tests, reads := testsReadingDocs(t)
	checked := 0
	for pkg, found := range reads {
		for test, docs := range found {
			for _, doc := range docs {
				checked++
				if slices.Contains(docRecords, doc) {
					t.Errorf("%s of %s reads the record %s: a change of a record starts no test", test, pkg, doc)
				} else if !listed(list, doc, pkg, test) {
					t.Errorf("%s of %s reads %s and is not in the list of scripts/changes.sh", test, pkg, doc)
				}
			}
		}
	}
	if checked < len(list) {
		t.Fatalf("the scan found %d reads for the %d lines of the list", checked, len(list))
	}
	for _, e := range list {
		for _, r := range docRecords {
			if ok, _ := path.Match(e.doc, r); ok {
				t.Errorf("the record %s is in the list of scripts/changes.sh", r)
			}
		}
		if e.run == nil {
			if e.doc != "THIRD_PARTY_LICENSES.md" {
				t.Errorf("%s runs the full CI: name its tests instead", e.doc)
			}
			continue
		}
		if !slices.ContainsFunc(tests[e.pkg], func(test string) bool {
			return e.run.MatchString(test) && slices.ContainsFunc(reads[e.pkg][test], func(doc string) bool { return listed([]docEntry{e}, doc, e.pkg, test) })
		}) {
			t.Errorf("%s: no test of %s named %s reads it", e.doc, e.pkg, e.run)
		}
	}
}

// TestChanges_DocTests (scenario 508): a change of documents only, one of
// which a test reads, runs its tests; the same document with a file of code
// runs the full CI.
func TestChanges_DocTests(t *testing.T) {
	const vault = "./cmd/aldap=TestStage38d_WaysOfDirectoryPasswords"
	for _, c := range []struct {
		paths []string
		want  string
	}{
		{[]string{"docs/vault.md"}, vault},
		{[]string{"docs/cache.md", "docs/vault.md", "docs/STATE.md"}, vault},
		{[]string{"docs/vault.md", "docs/config.md"}, vault + " ./internal/config=TestConfigDocsInSync"},
		{[]string{"docs/upstream.md", "README.md"}, "./cmd/aldap=TestStage38d_OldestDomainController"},
		{[]string{"docs/vault.md", "cmd/aldap/main.go"}, ""},
		{[]string{"docs/vault.md", "scripts/changes.sh"}, ""},
		{[]string{"docs/vault.md", "THIRD_PARTY_LICENSES.md"}, ""},
		{[]string{"docs/STATE.md"}, ""},
	} {
		if _, got := changeClass(t, c.paths...); got != c.want {
			t.Errorf("%v: doc_tests=%q, want %q", c.paths, got, c.want)
		}
	}
}

// TestDocTests_Workflow: the jobs of the full CI ask both answers of
// scripts/changes.sh, and the job of the documents runs what it named.
func TestDocTests_Workflow(t *testing.T) {
	jobs := yamlBlocks(strings.Split(repoFile(t, ".github/workflows/ci.yml"), "\n"), "jobs:", 2)
	body := func(name string) string {
		if len(jobs[name]) == 0 {
			t.Fatalf("ci.yml has no job %s", name)
		}
		return strings.Join(jobs[name], "\n")
	}
	const full = "if: needs.changes.outputs.docs_only != 'true' && needs.changes.outputs.doc_tests == ''"
	for _, name := range []string{"lint", "test"} {
		if !strings.Contains(body(name), full) {
			t.Errorf("the job %s does not have %q", name, full)
		}
	}
	for _, want := range []string{"needs: changes", "if: needs.changes.outputs.doc_tests != ''", `scripts/doc-tests.sh "${tests[@]}"`} {
		if !strings.Contains(body("doc-tests"), want) {
			t.Errorf("the job doc-tests does not have %q", want)
		}
	}
	if strings.Contains(body("light"), "if:") {
		t.Error("the job light has a condition: it runs for every change")
	}
}

// TestDocTests_Run: scripts/doc-tests.sh runs the tests it is given and fails
// for a package that has none of that name.
func TestDocTests_Run(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	for _, c := range []struct {
		args []string
		code int
	}{
		{[]string{"./internal/config=TestConfigDocsInSync"}, 0},
		{[]string{"./internal/config=TestConfigDocsInSyncGone"}, 1},
		{nil, 2},
	} {
		cmd := exec.CommandContext(t.Context(), "bash", append([]string{repoPath(t, "scripts", "doc-tests.sh")}, c.args...)...)
		cmd.Dir = repoPath(t)
		out, err := cmd.CombinedOutput()
		if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != c.code {
			t.Errorf("doc-tests.sh %v: %v, want code %d\n%s", c.args, err, c.code, out)
		}
	}
}
