package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The planted values are assembled at run time so that this file itself stays
// clean for scripts/check-privacy.sh.
var (
	plantedMail    = "jane.doe" + "@" + "corpmail" + ".net"
	plantedTrailer = "Co-Authored" + "-By: Someone <x@y.example>"
	plantedSession = "https://claude" + ".ai/code/" + "session_0123456789"
	plantedBranch  = "see claude" + "/brave-turing-ab12cd for details"
	plantedHome    = "cd /home/" + "jdoe/work"
	plantedToken   = "Tok-Owner-" + "Handle"
)

type privacyRun struct {
	out  string
	code int
}

func runPrivacy(t *testing.T, dir string, env ...string) privacyRun {
	t.Helper()
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash not available")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "scripts", "check-privacy.sh"))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "bash", script, dir)
	// GIT_CEILING_DIRECTORIES: a temp dir inside a checkout must not inherit its commits.
	cmd.Env = append(os.Environ(), "FORBIDDEN_TOKENS=", "ALLOWED_COMMIT_EMAILS=", "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	cmd.Env = append(cmd.Env, env...)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return privacyRun{out: buf.String(), code: code}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestCheckPrivacy_Tree: every built-in check and FORBIDDEN_TOKENS report
// path:line and the check name, never the matched text; generic examples pass.
func TestCheckPrivacy_Tree(t *testing.T) {
	clean := "addr alice@test.aldap, bob@corp.example, j@example.com\n" +
		"home /home/aldap and /home/jsmith, API /users/{user_id}\n" +
		"unit user@1001.service, module x@v1.2.3, .claude/settings.json\n"
	cases := []struct {
		name, body, check string
		env               []string
	}{
		{"mail", plantedMail, "e-mail address outside reserved domains", nil},
		{"trailer", plantedTrailer, "commit trailer", nil},
		{"session", plantedSession, "session link or marker", nil},
		{"branch", plantedBranch, "session branch name", nil},
		{"home", plantedHome, "home directory path", nil},
		{"token", "owner " + strings.ToLower(plantedToken), "forbidden token", []string{"FORBIDDEN_TOKENS=other, " + plantedToken}},
	}
	t.Run("clean", func(t *testing.T) {
		r := runPrivacy(t, writeTree(t, map[string]string{"a.md": clean}))
		if r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.out)
		}
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{"a.md": clean, "docs/b.md": "line one\n" + c.body + "\n"})
			r := runPrivacy(t, dir, c.env...)
			if r.code != 1 {
				t.Fatalf("exit %d, want 1: %s", r.code, r.out)
			}
			if !strings.Contains(r.out, "docs/b.md:2: "+c.check) {
				t.Errorf("output %q lacks docs/b.md:2: %s", r.out, c.check)
			}
			if strings.Contains(r.out, "a.md") {
				t.Errorf("clean file reported: %q", r.out)
			}
			for _, secret := range []string{c.body, plantedToken, strings.ToLower(plantedToken)} {
				if strings.Contains(r.out, secret) {
					t.Errorf("output leaks the matched text %q", secret)
				}
			}
		})
	}
}

// TestCheckPrivacy_LicenseTexts: the check of e-mail addresses skips only
// the license texts directly in internal/licenses/texts (*.txt), which keep
// the copyright lines of third-party authors verbatim; an address anywhere
// else, also next to them, is reported, and the other checks still read the
// license texts.
func TestCheckPrivacy_LicenseTexts(t *testing.T) {
	notice := "Copyright (c) 2011 Some Author (" + plantedMail + ")\n"
	t.Run("skipped", func(t *testing.T) {
		dir := writeTree(t, map[string]string{"internal/licenses/texts/ldap.txt": "The MIT License\n\n" + notice})
		if r := runPrivacy(t, dir); r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.out)
		}
	})
	for name, file := range map[string]string{
		"subdirectory":     "internal/licenses/texts/sub/ldap.txt",
		"not a text file":  "internal/licenses/texts/ldap.go",
		"package":          "internal/licenses/ldap.txt",
		"another root":     "vendor/internal/licenses/texts/ldap.txt",
		"similar name":     "internal/licenses/texts2/ldap.txt",
		"prefix of folder": "internal/licenses/textsx/ldap.txt",
	} {
		t.Run(name, func(t *testing.T) {
			dir := writeTree(t, map[string]string{file: "line one\n" + notice})
			r := runPrivacy(t, dir)
			if r.code != 1 || !strings.Contains(r.out, file+":2: e-mail address outside reserved domains") {
				t.Fatalf("exit %d, want the address of %s reported: %s", r.code, file, r.out)
			}
		})
	}
	t.Run("other checks", func(t *testing.T) {
		dir := writeTree(t, map[string]string{"internal/licenses/texts/ldap.txt": notice + plantedHome + "\n" + plantedSession + "\n"})
		r := runPrivacy(t, dir)
		for _, want := range []string{
			"internal/licenses/texts/ldap.txt:2: home directory path",
			"internal/licenses/texts/ldap.txt:3: session link or marker",
		} {
			if !strings.Contains(r.out, want) {
				t.Errorf("output %q lacks %s", r.out, want)
			}
		}
		if r.code != 1 || strings.Contains(r.out, "ldap.txt:1:") {
			t.Errorf("exit %d, want 1 and no finding of line 1: %s", r.code, r.out)
		}
	})
}

// TestCheckPrivacy_WorktreeGitFile: in a git worktree .git is a file holding
// the absolute path of the main repository; like the .git directory it is not
// part of the tree and is not reported.
func TestCheckPrivacy_WorktreeGitFile(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.md": "clean\n", ".git": "gitdir: " + plantedHome + "/repo/.git/worktrees/wt\n"})
	if r := runPrivacy(t, dir); r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.out)
	}
}

// TestCheckPrivacy_Commits: author/committer addresses outside the allowed
// identities, trailers and tokens in commit metadata are reported by hash only.
func TestCheckPrivacy_Commits(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	const okMail = "bot@project.example"
	allow := "ALLOWED_COMMIT_EMAILS=" + okMail
	commit := func(t *testing.T, dir, mail, msg string) string {
		t.Helper()
		git := func(args ...string) string {
			cmd := exec.CommandContext(t.Context(), "git", args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "HOME="+dir,
				"GIT_AUTHOR_NAME=Bot", "GIT_AUTHOR_EMAIL="+mail,
				"GIT_COMMITTER_NAME=Bot", "GIT_COMMITTER_EMAIL="+mail)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("git %v: %v %s", args, err, out)
			}
			return strings.TrimSpace(string(out))
		}
		if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
			git("init", "-q")
		}
		git("commit", "-q", "--allow-empty", "-m", msg)
		return git("rev-parse", "HEAD")
	}
	cases := []struct {
		name, mail, msg, check string
		env                    []string
	}{
		{"address", plantedMail, "stage-1: x", "author or committer address", nil},
		{"trailer", okMail, "stage-1: x\n\n" + plantedTrailer, "trailer or session link in message", nil},
		{"session", okMail, "stage-1: x\n\n" + plantedSession, "trailer or session link in message", nil},
		{"token", okMail, "stage-1: " + plantedToken, "forbidden token in metadata", []string{"FORBIDDEN_TOKENS=" + plantedToken}},
	}
	t.Run("clean", func(t *testing.T) {
		dir := t.TempDir()
		commit(t, dir, okMail, "stage-1: clean")
		if r := runPrivacy(t, dir, allow); r.code != 0 {
			t.Fatalf("exit %d: %s", r.code, r.out)
		}
	})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			commit(t, dir, okMail, "stage-1: clean")
			hash := commit(t, dir, c.mail, c.msg)
			r := runPrivacy(t, dir, append([]string{allow}, c.env...)...)
			if r.code != 1 {
				t.Fatalf("exit %d, want 1: %s", r.code, r.out)
			}
			if !strings.Contains(r.out, "commit "+hash+": "+c.check) {
				t.Errorf("output %q lacks commit %s: %s", r.out, hash, c.check)
			}
			for _, secret := range []string{c.mail, plantedTrailer, plantedSession, plantedToken} {
				if c.mail == okMail && secret == okMail {
					continue
				}
				if strings.Contains(r.out, secret) {
					t.Errorf("output leaks %q", secret)
				}
			}
		})
	}
}
