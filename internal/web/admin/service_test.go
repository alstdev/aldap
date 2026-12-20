package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"aldap/internal/web/core"
)

// TestService_Refusals is TESTING.md 287: an action on the service the
// core refuses says on the page why nothing was done, never with the
// details of the server.
func TestService_Refusals(t *testing.T) {
	cases := []struct {
		name, path, call string
		err              error
		target, notice   string
	}{
		{"a file with errors", pathReload, "reload", coreError(http.StatusConflict, core.CodeInvalidConfig), "/settings?notice=reload-invalid", "done.reload_invalid"},
		{"a copy a moment ago", pathBackupNow, "backup-now", coreError(http.StatusConflict, core.CodeBackupRecent), "/?notice=backup-recent", "done.backup_recent"},
		{"copies off", pathBackupNow, "backup-now", coreError(http.StatusConflict, core.CodeNoBackupDir), "/?notice=backup-off", "done.backup_off"},
		{"a failed copy", pathBackupNow, "backup-now", coreError(http.StatusServiceUnavailable, core.CodeBackupFailed), "/?notice=backup-failed", "done.backup_failed"},
		{"no link", pathAdminLinkRevoke, "admin-link-revoke", coreError(http.StatusNotFound, "not_found"), "/admins?notice=changed", "done.changed"},
	}
	for _, lang := range []string{"en", "uk"} {
		for _, tc := range cases {
			t.Run(lang+" "+tc.name, func(t *testing.T) {
				e := actionEnv(t, core.RoleAdmin)
				e.lang = langHeader[lang]
				e.core.failWith(tc.call, tc.err)
				form := url.Values{}
				if tc.path == pathAdminLinkRevoke {
					form.Set("account", "m.bondar")
				}
				r := e.act(tc.path, form)
				if r.Code != http.StatusSeeOther || r.Header().Get("Location") != tc.target {
					t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
				}
				e.has(e.get(tc.target), tc.notice)
			})
		}
	}
}

// TestService_StoreUnlock is TESTING.md 285: the overview of a locked
// store offers the role admin to ask for the key again; with the
// permission of the server the form asks the core, without it the card
// asks for the permission; the page says whether the store opened.
func TestService_StoreUnlock(t *testing.T) {
	t.Run("roles", func(t *testing.T) {
		for _, role := range []string{core.RoleViewer, core.RoleOperator} {
			e := actionEnv(t, role)
			e.core.set(func(f *fakeCore) { f.overview.Store.State = "locked" })
			r := e.get(pathHome)
			e.hasNot(r, "overview.store.retry", "overview.store.retry_permit")
			if strings.Contains(r.body, `action="`+pathStoreUnlock+`"`) || strings.Contains(r.body, `action="/permit"`) {
				t.Errorf("%s: the overview offers the key of the store", role)
			}
			if r := e.act(pathStoreUnlock, url.Values{}); r.Code != http.StatusForbidden {
				t.Errorf("%s: %d", role, r.Code)
			}
		}
	})
	t.Run("without the permission", func(t *testing.T) {
		e := actionEnv(t, core.RoleAdmin)
		e.core.set(func(f *fakeCore) { f.overview.Store.State = "locked" })
		r := e.get(pathHome)
		e.has(r, "overview.store.retry_permit", "permit.need.ask")
		if strings.Contains(r.body, `action="`+pathStoreUnlock+`"`) || !strings.Contains(r.body, `action="/permit"`) {
			t.Error("without the permission the card offers the key, not the permission")
		}
		// A form sent from an older page: the core refuses it.
		r = e.act(pathStoreUnlock, url.Values{})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/?notice=permit-needed" {
			t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
		}
		e.has(e.get("/?notice=permit-needed"), "done.permit_needed")
	})
	t.Run("with the permission", func(t *testing.T) {
		e := actionEnv(t, core.RoleAdmin)
		e.core.set(func(f *fakeCore) {
			f.overview.Store.State = "locked"
			f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute)}
		})
		r := e.get(pathHome)
		e.has(r, "overview.store.retry")
		e.hasNot(r, "overview.store.retry_permit")
		if !strings.Contains(r.body, `action="`+pathStoreUnlock+`"`) {
			t.Fatal("the card does not offer the key")
		}
		r = e.act(pathStoreUnlock, url.Values{})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/?notice=store-opened" || e.core.called("store-unlock") != 1 {
			t.Fatalf("%d %q %v", r.Code, r.Header().Get("Location"), e.core.calls)
		}
		e.has(e.get("/?notice=store-opened"), "done.store_opened")
		e.core.set(func(f *fakeCore) { f.storeStays = true })
		r = e.act(pathStoreUnlock, url.Values{})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/?notice=store-locked" {
			t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
		}
		e.has(e.get("/?notice=store-locked"), "done.store_locked")
	})
	t.Run("an open store", func(t *testing.T) {
		e := actionEnv(t, core.RoleAdmin)
		e.hasNot(e.get(pathHome), "overview.store.retry", "overview.store.retry_permit")
	})
}

// TestService_Diagnostics is TESTING.md 284: the settings offer the role
// admin the diagnostic bundle; with the permission of the server the form
// asks the core, after a fresh code, and the file comes under a policy
// that lets nothing in it run; without the permission the row asks for
// it.
func TestService_Diagnostics(t *testing.T) {
	t.Run("roles", func(t *testing.T) {
		for _, role := range []string{core.RoleViewer, core.RoleOperator} {
			e := actionEnv(t, role)
			r := e.get(pathSettings)
			e.hasNot(r, "settings.diagnostics.lead", "settings.diagnostics.button")
			if strings.Contains(r.body, `action="`+pathDiagnostics+`"`) {
				t.Errorf("%s: the settings offer the diagnostic bundle", role)
			}
			if r := e.act(pathDiagnostics, url.Values{}); r.Code != http.StatusForbidden || e.core.called("diagnostics") != 0 {
				t.Errorf("%s: %d", role, r.Code)
			}
		}
	})
	t.Run("without the permission", func(t *testing.T) {
		e := actionEnv(t, core.RoleAdmin)
		r := e.get(pathSettings)
		e.has(r, "settings.diagnostics.lead", "permit.need.ask")
		e.hasNot(r, "settings.diagnostics.button")
		if strings.Contains(r.body, `action="`+pathDiagnostics+`"`) || !strings.Contains(r.body, `action="/permit"`) {
			t.Error("without the permission the row offers the file, not the permission")
		}
		// A form sent from an older page: the core refuses it.
		r = e.act(pathDiagnostics, url.Values{})
		if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/settings?notice=permit-needed" {
			t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
		}
		e.has(e.get("/settings?notice=permit-needed"), "done.permit_needed")
	})
	t.Run("with the permission", func(t *testing.T) {
		e := actionEnv(t, core.RoleAdmin)
		e.core.set(func(f *fakeCore) {
			f.permit = fakePermit{state: core.PermitActive, until: testNow.Add(30 * time.Minute)}
			f.stale = true
		})
		r := e.get(pathSettings)
		e.has(r, "settings.diagnostics.lead", "settings.diagnostics.button")
		if !strings.Contains(r.body, `action="`+pathDiagnostics+`"`) {
			t.Fatal("the row does not offer the file")
		}
		r = e.act(pathDiagnostics, url.Values{})
		if r.Code != http.StatusOK || !strings.Contains(r.body, `name="otp"`) || e.core.called("stale diagnostics") != 1 {
			t.Fatalf("without a fresh code: %d", r.Code)
		}
		fields := stepUpFields(t, r.body)
		fields.Set("otp", testCode)
		r = e.act(pathDiagnostics, fields)
		if r.Code != http.StatusOK || r.body != fakeBundle || e.core.called("diagnostics") != 1 {
			t.Fatalf("after the code: %d %q", r.Code, r.body)
		}
		for name, want := range map[string]string{
			"Content-Disposition": `attachment; filename="aldap-bundle.tgz"`, "Content-Security-Policy": "sandbox; default-src 'none'",
			"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Content-Type": "application/gzip",
		} {
			if got := r.Header().Get(name); got != want {
				t.Errorf("%s: %q, want %q", name, got, want)
			}
		}
	})
}
