package portal

import (
	"errors"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// reAddress finds the addresses of the page in its source.
var reAddress = regexp.MustCompile(`\bpath[A-Z]\w*\s*=\s*"(/[^"]*)"`)

// addresses are all the addresses the source of the page names.
func addresses(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range reAddress.FindAllStringSubmatch(string(src), -1) {
			found[m[1]] = true
		}
	}
	if len(found) < 25 {
		t.Fatalf("only %d addresses found", len(found))
	}
	return slices.Sorted(maps.Keys(found))
}

// TestHidden_CoreRefuses is TESTING 647: an address that answers like an
// unknown one without a session does so for a session nobody confirmed too,
// whatever the core answers: also while it is not there.
func TestHidden_CoreRefuses(t *testing.T) {
	t.Parallel()
	same := func(a, b resp) bool {
		return a.Code == b.Code && headerText(a.Header()) == headerText(b.Header()) &&
			reOneTime.ReplaceAllString(a.body, "$1") == reOneTime.ReplaceAllString(b.body, "$1")
	}
	var hidden []string
	for _, path := range addresses(t) {
		if same(noticeEnv(t, "en").get(path), noticeEnv(t, "en").get("/no-such-page")) && path != pathHome {
			hidden = append(hidden, path)
		}
	}
	if !slices.Contains(hidden, pathNotice) {
		t.Fatalf("the addresses that hide: %v", hidden)
	}
	for _, path := range hidden {
		for _, refusal := range []error{core.ErrSession, core.ErrUnavailable, core.ErrBusy, core.ErrStoreLocked, core.ErrForbidden, core.ErrNotFound,
			core.ErrCSRF, errors.New("an answer nobody expects")} {
			var got [2]resp
			for i, p := range []string{path, "/no-such-page"} {
				e := readEnv(t, "en")
				e.core.failWith("session", refusal)
				got[i] = e.get(p)
			}
			if got[0].Code != http.StatusNotFound || !same(got[0], got[1]) {
				t.Errorf("%s: %v: %d, an unknown address %d\n%s\n--\n%s", path, refusal, got[0].Code, got[1].Code,
					headerText(got[0].Header()), headerText(got[1].Header()))
			}
		}
	}
	// The session is confirmed and ends before the text is read.
	e := readEnv(t, "en")
	e.core.failWith("notice", core.ErrSession)
	if r := e.get(pathNotice); r.Code != http.StatusNotFound {
		t.Errorf("a session that ends meanwhile: %d %q", r.Code, r.Header().Get("Location"))
	}
	// A person whose session is confirmed learns that the core is down.
	e.core.failWith("notice", core.ErrUnavailable)
	if r := e.get(pathNotice); r.Code != http.StatusServiceUnavailable {
		t.Errorf("a confirmed session while the core is down: %d", r.Code)
	}
}
