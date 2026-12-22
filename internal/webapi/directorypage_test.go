package webapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestDirectoryPage_Session: while the page takes the password of the
// directory from everyone, a session it opened makes every call but those
// that connect 2FA; the choice applies to an open session at once, both
// ways (SPEC §35.7).
func TestDirectoryPage_Session(t *testing.T) {
	t.Parallel()
	e, page := codesEnv(t, withPrivacy(newFakePrivacy(0)))
	set := func(on bool) {
		page.mu.Lock()
		defer page.mu.Unlock()
		page.directoryPage = on
	}
	set(true)
	r, l := e.codeLogin("victor", victorPass, e.codeOf(victorSecret))
	if r.status != http.StatusOK || !l.DirectoryPassword || !l.WholePage || !l.PersonalData {
		t.Fatalf("sign-in: %d %s", r.status, r.body)
	}
	never := map[string]bool{"POST totp/start": true, "POST totp/confirm": true}
	n := 0
	for _, rt := range Routes() {
		if rt.App != AppPortal || !rt.Session || strings.Contains(rt.Path, "{") {
			continue
		}
		path := strings.TrimPrefix(rt.Path, portalPrefix)
		if path == "logout" {
			continue
		}
		refused := func() bool {
			r := e.page(l, rt.Method, path, struct{}{})
			return r.status == http.StatusNotFound && r.code() == "not_found"
		}
		if never[rt.Method+" "+path] {
			n++
			if !refused() {
				t.Errorf("%s %s is open to a session of the password of the directory", rt.Method, path)
			}
			continue
		}
		if path == "password/change" && refused() {
			t.Errorf("%s %s is closed", rt.Method, path)
		}
	}
	if n != len(never) {
		t.Fatalf("%d calls that connect 2FA", n)
	}
	var acc PortalAccount
	if r := e.page(l, "GET", "account", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &acc) != nil || !acc.DirectoryPassword || acc.Privacy == nil {
		t.Errorf("account: %d %s", r.status, r.body)
	}
	set(false)
	if r := e.page(l, "POST", "password/change", struct{}{}); r.status != http.StatusNotFound || r.code() != "not_found" {
		t.Errorf("a call of own passwords after the choice was undone: %d %s", r.status, r.body)
	}
	var sess PortalSession
	if r := e.page(l, "GET", "session", nil); r.status != http.StatusOK || json.Unmarshal(r.body, &sess) != nil || sess.WholePage || sess.PersonalData {
		t.Errorf("session after the choice was undone: %d %s", r.status, r.body)
	}
}
