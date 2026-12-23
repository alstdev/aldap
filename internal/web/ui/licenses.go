package ui

import "aldap/internal/licenses"

// programName is the name of the program on the page of the licenses.
const programName = "Insigno"

// The page lists the program and the third-party parts of the web
// container with their license texts (internal/licenses, which tests
// against the modules of cmd/aldap-web). The user page and the panel show
// the same list (SPEC §21.3, §22.1); aldapctl licenses prints it too.

// stdNameKey names the Go standard library in the catalog.
const stdNameKey = "licenses.go"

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
	text := licenses.Own.Text()
	out := LicenseList{Own: LicenseView{
		Name:  programName,
		Terms: p.T("licenses.terms.own", "license", licenses.Own.License, "copyright", licenses.Copyright(text)),
		Text:  text,
	}}
	for _, c := range licenses.Web() {
		v := LicenseView{Name: c.Name(), Code: true, Terms: p.T("licenses.terms.part", "license", c.License), Text: c.Text()}
		if c.Std() {
			v.Name, v.Code = p.T(stdNameKey), false
		}
		out.Parts = append(out.Parts, v)
	}
	return out
}
