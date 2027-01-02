package admin

// This file: the actions of the console on the service itself (SPEC
// §33.3): reading the configuration file again and a copy of the store
// at once (level 2), asking for the second key half of the store once
// more and the diagnostic bundle (level 3), and canceling the console
// link of an administrator (level 2). The core checks the role, the
// fresh code and the permission of the server of every call.

import (
	"errors"
	"io"
	"net/http"

	"aldap/internal/web"
	"aldap/internal/web/core"
)

// Paths of the actions on the service.
const (
	pathReload          = "/settings/reload"
	pathBackupNow       = "/store/backup"
	pathStoreUnlock     = "/store/unlock"
	pathAdminLinkRevoke = "/admins/link/revoke"
	pathDiagnostics     = "/settings/diagnostics"
)

// serviceRoutes adds the forms of the actions on the service.
func (h *Handler) serviceRoutes() {
	h.mux.HandleFunc("POST "+pathReload, h.reload)
	h.mux.HandleFunc("POST "+pathBackupNow, h.backupNow)
	h.mux.HandleFunc("POST "+pathStoreUnlock, h.storeUnlock)
	h.mux.HandleFunc("POST "+pathAdminLinkRevoke, h.adminLinkRevoke)
	h.mux.HandleFunc("POST "+pathAdminLost, h.adminLost)
	h.mux.HandleFunc("POST "+pathDiagnostics, h.diagnostics)
}

// reload asks the core to read the configuration file again. A file
// with errors changes nothing; the page sends the administrator to the
// check on the server, which names the errors.
func (h *Handler) reload(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "settings.title")
	if !ok {
		return
	}
	notice := "reloaded"
	if h.run(w, r, p, pathSettings, func() error {
		err := h.core.AdminReload(r.Context(), p.who)
		if refusalCode(err) == core.CodeInvalidConfig {
			notice = "reload-invalid"
			return nil
		}
		return err
	}) == done {
		web.Redirect(w, withNotice(pathSettings, notice))
	}
}

// backupNow asks the core for a copy of the store at once; the copy
// stays on the server with the scheduled ones.
func (h *Handler) backupNow(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "overview.title")
	if !ok {
		return
	}
	notice := "backup-made"
	if h.run(w, r, p, pathHome, func() error {
		_, err := h.core.AdminBackupNow(r.Context(), p.who)
		switch refusalCode(err) {
		case core.CodeBackupRecent:
			notice = "backup-recent"
		case core.CodeNoBackupDir:
			notice = "backup-off"
		case core.CodeBackupFailed:
			// The copy failed on the server; the card of the copies
			// shows it, and the event names the reason.
			notice = "backup-failed"
		default:
			return err
		}
		return nil
	}) == done {
		web.Redirect(w, withNotice(pathHome, notice))
	}
}

// storeUnlock asks the core for the second key half of the store once
// more; it needs the permission of the server.
func (h *Handler) storeUnlock(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "overview.title")
	if !ok {
		return
	}
	notice := "store-locked"
	if h.run(w, r, p, pathHome, func() error {
		st, err := h.core.AdminStoreUnlock(r.Context(), p.who)
		switch {
		case err == nil && st.State == "unlocked":
			notice = "store-opened"
		case err == nil:
		case errors.Is(err, core.ErrPermit):
			notice = "permit-needed"
		default:
			return err
		}
		return nil
	}) == done {
		web.Redirect(w, withNotice(pathHome, notice))
	}
}

// adminLost confirms that an account lost its role after a reading of the role
// groups that was not complete (SPEC §50.2, rule 8).
func (h *Handler) adminLost(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "admins.title")
	if !ok {
		return
	}
	key, ok := accountField(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	notice := "role-lost"
	if h.run(w, r, p, pathAdmins, func() error {
		_, err := h.core.AdminConfirmLost(r.Context(), p.who, []string{key})
		var refusal *core.Error
		if errors.As(err, &refusal) && refusal.Code == "not_waiting" {
			notice = "changed" // somebody else confirmed it, or the groups were read
			return nil
		}
		return err
	}) == done {
		web.Redirect(w, withNotice(pathAdmins, notice))
	}
}

// adminLinkRevoke cancels the console link of an administrator that is
// not used yet.
func (h *Handler) adminLinkRevoke(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "admins.title")
	if !ok {
		return
	}
	account, ok := accountField(r)
	if !ok {
		h.Fail(w, r, http.StatusBadRequest)
		return
	}
	if h.run(w, r, p, pathAdmins, func() error { return h.core.AdminAdminLinkRevoke(r.Context(), p.who, account) }) == done {
		web.Redirect(w, withNotice(pathAdmins, "admin-link-canceled"))
	}
}

// diagnostics hands over the diagnostic bundle of the core as a file,
// under a policy that lets nothing in it run.
func (h *Handler) diagnostics(w http.ResponseWriter, r *http.Request) {
	p, ok := h.action(w, r, "settings.title")
	if !ok {
		return
	}
	var body io.ReadCloser
	if h.run(w, r, p, pathSettings, func() error {
		var err error
		body, err = h.core.AdminDiagnostics(r.Context(), p.who)
		if errors.Is(err, core.ErrPermit) {
			return nil
		}
		return err
	}) != done {
		return
	}
	if body == nil {
		web.Redirect(w, withNotice(pathSettings, "permit-needed"))
		return
	}
	defer body.Close() //nolint:errcheck // read only
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+core.DiagnosticsFileName+`"`)
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, body) //nolint:errcheck // an attachment under a sandbox policy with nosniff, not a page; the client or the core went away
}
