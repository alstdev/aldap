package ui

import (
	"embed"
	"strings"
)

// The license texts: licenses/aldap.txt is the LICENSE of the project,
// the others are the license files of the components, unchanged (tests
// compare them with their sources). The user page and the panel show the
// same list (SPEC §21.3, §22.1).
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
	{nameKey: "licenses.go", license: "BSD-3-Clause", file: "go.txt"},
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

// LicenseView is one entry of the list of licenses.
type LicenseView struct {
	Name string
	// Code marks a name that is the path of a module.
	Code  bool
	Terms string
	Text  string
}

// LicenseList is the program and its third-party parts with their
// license texts, as the template "licenses" shows them.
type LicenseList struct {
	Own   LicenseView
	Parts []LicenseView
}

// Licenses returns the list of licenses in the language of the page. It
// needs nothing from the core: the texts are in the container.
func (p *Page) Licenses() LicenseList {
	text := own.text()
	out := LicenseList{Own: LicenseView{
		Name:  programName,
		Terms: p.T("licenses.terms.own", "license", own.license, "copyright", copyright(text)),
		Text:  text,
	}}
	for _, c := range components {
		v := LicenseView{Name: c.module, Code: true, Terms: p.T("licenses.terms.part", "license", c.license), Text: c.text()}
		if c.module == "" {
			v.Name, v.Code = p.T(c.nameKey), false
		}
		out.Parts = append(out.Parts, v)
	}
	return out
}
