package portal

import (
	"net/http"

	"aldap/internal/web/ui"
)

// pathLicenses is the page of the licenses of the program and of what
// it is built from.
const pathLicenses = "/licenses"

// licensesPage is the data of the page of the licenses.
type licensesPage struct {
	*page
	Licenses ui.LicenseList
}

// licenses shows the licenses. The page needs no session and nothing
// from the core but the name of the organization.
func (h *Handler) licenses(w http.ResponseWriter, r *http.Request) {
	p := licensesPage{page: h.start(w, r, "licenses.title")}
	p.Licenses = p.Page.Licenses()
	h.render.Render(w, http.StatusOK, "licenses", p)
}
