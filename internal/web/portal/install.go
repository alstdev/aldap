package portal

import (
	"encoding/json"
	"net/http"

	"aldap/internal/web"
	"aldap/internal/web/ui"
)

// pathManifest is the description of the user page as an application (SPEC
// §41.5).
const pathManifest = "/manifest.webmanifest"

// manifest is the description of the application. It holds nothing of the
// settings: anybody reads it without a sign-in.
type manifest struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	ShortName  string         `json:"short_name"`
	StartURL   string         `json:"start_url"`
	Scope      string         `json:"scope"`
	Display    string         `json:"display"`
	Background string         `json:"background_color"`
	Icons      []manifestIcon `json:"icons"`
}

type manifestIcon struct {
	Src     string `json:"src"`
	Sizes   string `json:"sizes"`
	Type    string `json:"type"`
	Purpose string `json:"purpose,omitempty"`
}

// offerInstall links the description of the application from the page of
// the answer and lets the browser load it.
func (p *page) offerInstall(w http.ResponseWriter) {
	p.Manifest = pathManifest
	web.AllowManifest(w.Header())
}

// Install reports that the page may offer to install itself.
func (p *page) Install() bool { return p.Manifest != "" }

// manifest serves the description of the application. Without the setting,
// and while the core does not say what is set, there is none.
func (h *Handler) manifest(w http.ResponseWriter, r *http.Request) {
	info, err := h.coreInfo(r)
	if err != nil || !info.Install {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	// The name is a brand: the same in every language.
	name := h.render.Bundle().Catalog(ui.LangEN).T("brand.product")
	m := manifest{ID: pathHome, Name: name, ShortName: name, StartURL: pathHome, Scope: pathHome, Display: "standalone", Background: "#ffffff"}
	for _, icon := range ui.AppIcons {
		m.Icons = append(m.Icons, manifestIcon{Src: h.render.Asset(icon.File), Sizes: icon.Sizes, Type: "image/png", Purpose: icon.Purpose})
	}
	body, err := json.Marshal(m)
	if err != nil {
		h.quiet.Error("the description of the application not built", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/manifest+json")
	_, _ = w.Write(body) //nolint:errcheck // the browser may be gone
}
