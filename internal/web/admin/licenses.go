package admin

import (
	"net/http"

	"aldap/internal/web/ui"
)

// licensesPage is the data of the page of the licenses (SPEC §21.3): the
// list of the user page, for any role, after sign-in.
type licensesPage struct {
	*panelPage
	Licenses ui.LicenseList
}

func (h *Handler) licenses(w http.ResponseWriter, r *http.Request) {
	base, ok := h.panel(w, r, "licenses.title")
	if !ok {
		return
	}
	base.OnLicenses = true
	p := licensesPage{panelPage: base, Licenses: base.Licenses()}
	h.render.Render(w, http.StatusOK, "licenses", p)
}

// orText returns s, or other when s is empty.
func orText(s, other string) string {
	if s == "" {
		return other
	}
	return s
}
