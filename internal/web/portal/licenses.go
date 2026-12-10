package portal

import (
	"embed"
	"net/http"
	"strings"
)

// pathLicenses is the page of the licenses of the program and of what
// it is built from.
const pathLicenses = "/licenses"

// The license texts: licenses/aldap.txt is the LICENSE of the project,
// the others are the license files of the components, unchanged (tests
// compare them with their sources).
//
//go:embed licenses/*.txt
var licenseFiles embed.FS

// programName is the name of the program on the page of the licenses.
const programName = "ALDAP"

// component is a part of the web container that has a license of its
// own.
type component struct {
	// module is the path of a Go module; empty for a part that is named
	// by a text of the catalog (nameKey).
	module  string
	nameKey string
	// license is the SPDX identifier.
	license string
	// file is the license text in licenses/.
	file string
}

// own is the program itself: the code of the project and the word list
// of the generator.
var own = component{license: "MIT", file: "aldap.txt"}

// components are the third-party parts linked into the web container.
// A test compares the list with the modules of cmd/aldap-web.
var components = []component{
	{module: "github.com/BurntSushi/toml", license: "MIT", file: "toml.txt"},
	{module: "rsc.io/qr", license: "BSD-3-Clause", file: "qr.txt"},
	{nameKey: "portal.licenses.go", license: "BSD-3-Clause", file: "go.txt"},
}

// text returns the license text of a component.
func (c component) text() string {
	data, err := licenseFiles.ReadFile("licenses/" + c.file)
	if err != nil {
		// The files are embedded: a missing one is caught by the tests.
		return ""
	}
	return string(data)
}

// copyright returns the first copyright line of a license text.
func copyright(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "Copyright") {
			return line
		}
	}
	return ""
}

// licenseView is one entry of the page of the licenses.
type licenseView struct {
	Name string
	// Code marks a name that is the path of a module.
	Code  bool
	Terms string
	Text  string
}

// licensesPage is the data of the page of the licenses.
type licensesPage struct {
	*page
	Own   licenseView
	Parts []licenseView
}

// licenses shows the licenses. The page needs no session and nothing
// from the core but the name of the organization.
func (h *Handler) licenses(w http.ResponseWriter, r *http.Request) {
	p := licensesPage{page: h.start(w, r, "portal.licenses.title")}
	text := own.text()
	p.Own = licenseView{
		Name:  programName,
		Terms: p.T("portal.licenses.terms.own", "license", own.license, "copyright", copyright(text)),
		Text:  text,
	}
	for _, c := range components {
		v := licenseView{Name: c.module, Code: true, Terms: p.T("portal.licenses.terms.part", "license", c.license), Text: c.text()}
		if c.module == "" {
			v.Name, v.Code = p.T(c.nameKey), false
		}
		p.Parts = append(p.Parts, v)
	}
	h.render.Render(w, http.StatusOK, "licenses", p)
}
