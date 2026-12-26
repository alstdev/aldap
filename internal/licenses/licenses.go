// Package licenses holds the license texts of ALDAP and of the
// third-party parts linked into aldap-web and aldapctl: the page of the
// licenses of the web interfaces and aldapctl licenses show them (SPEC
// §21.3, §22.1, §33.2). Every text is the license file of its source,
// unchanged; the tests compare the lists with the modules linked into the
// binaries and every text with its file.
package licenses

import (
	"embed"
	"strings"
)

//go:embed texts/*.txt
var texts embed.FS

// Part is a part of a program with a license of its own.
type Part struct {
	// Module is the path of a Go module; empty for the Go standard
	// library.
	Module string
	// Dir is the directory of the module with a license of its own;
	// empty: the root of the module.
	Dir string
	// License is the SPDX identifier.
	License string
	// GOOS limits the part to the binaries of one operating system;
	// empty: every one.
	GOOS string
	// file is the license text in texts/, notice the NOTICE file of an
	// Apache-2.0 part; src is the name of the license file in the
	// source (default LICENSE).
	file, notice, src string
}

// Name is the module path, with the directory for a part of a module;
// empty for the Go standard library.
func (p Part) Name() string {
	if p.Dir == "" {
		return p.Module
	}
	return p.Module + "/" + p.Dir
}

// Std reports the Go standard library.
func (p Part) Std() bool { return p.Module == "" }

// Text is the license text.
func (p Part) Text() string { return read(p.file) }

// Notice is the NOTICE text that goes with an Apache-2.0 license; empty
// without one.
func (p Part) Notice() string { return read(p.notice) }

func read(file string) string {
	if file == "" {
		return ""
	}
	data, err := texts.ReadFile("texts/" + file)
	if err != nil {
		// The files are embedded: a missing one is caught by the tests.
		return ""
	}
	return string(data)
}

// Own is ALDAP itself: the code of the project and the word list of the
// generator.
var Own = Part{Module: "aldap", License: "MIT", file: "aldap.txt"}

// Copyright returns the first copyright line of a license text.
func Copyright(text string) string {
	for _, line := range strings.Split(text, "\n") {
		if line = strings.TrimSpace(line); strings.HasPrefix(line, "Copyright") {
			return line
		}
	}
	return ""
}

// std is the Go standard library and runtime, linked into every binary.
var std = Part{License: "BSD-3-Clause", file: "go.txt"}

var (
	toml = Part{Module: "github.com/BurntSushi/toml", License: "MIT", file: "toml.txt", src: "COPYING"}
	qr   = Part{Module: "rsc.io/qr", License: "BSD-3-Clause", file: "qr.txt"}
	xsys = Part{Module: "golang.org/x/sys", License: "BSD-3-Clause", file: "x-sys.txt"}
)

// web are the third-party parts of aldap-web.
var web = []Part{toml, xsys, qr, std}

// ctl are the third-party parts of aldapctl.
var ctl = []Part{
	{Module: "github.com/Azure/go-ntlmssp", License: "MIT", file: "go-ntlmssp.txt"},
	toml,
	{Module: "github.com/Microsoft/go-winio", License: "MIT", GOOS: "windows", file: "go-winio.txt"},
	{Module: "github.com/beorn7/perks", License: "MIT", file: "perks.txt"},
	{Module: "github.com/cespare/xxhash/v2", License: "MIT", file: "xxhash.txt", src: "LICENSE.txt"},
	{Module: "github.com/go-asn1-ber/asn1-ber", License: "MIT", file: "asn1-ber.txt"},
	{Module: "github.com/go-ldap/ldap/v3", License: "MIT", file: "ldap.txt"},
	{Module: "github.com/google/uuid", License: "BSD-3-Clause", file: "uuid.txt"},
	{Module: "github.com/munnerz/goautoneg", License: "BSD-3-Clause", file: "goautoneg.txt"},
	{Module: "github.com/prometheus/client_golang", License: "Apache-2.0", file: "client_golang.txt", notice: "client_golang.notice.txt"},
	{Module: "github.com/prometheus/client_golang", Dir: "internal/github.com/golang/gddo", License: "BSD-3-Clause", file: "gddo.txt"},
	{Module: "github.com/prometheus/client_model", License: "Apache-2.0", file: "client_model.txt", notice: "client_model.notice.txt"},
	{Module: "github.com/prometheus/common", License: "Apache-2.0", file: "common.txt", notice: "common.notice.txt"},
	{Module: "github.com/prometheus/procfs", License: "Apache-2.0", GOOS: "linux", file: "procfs.txt", notice: "procfs.notice.txt"},
	{Module: "go.etcd.io/bbolt", License: "MIT", file: "bbolt.txt"},
	{Module: "golang.org/x/crypto", License: "BSD-3-Clause", file: "x-crypto.txt"},
	xsys,
	{Module: "golang.org/x/term", License: "BSD-3-Clause", file: "x-term.txt"},
	{Module: "google.golang.org/protobuf", License: "BSD-3-Clause", file: "protobuf.txt"},
	std,
}

// Web lists the third-party parts of aldap-web, the Go standard library
// last: the page of the licenses of the console and of the user page.
func Web() []Part { return append([]Part(nil), web...) }

// Ctl lists the third-party parts of aldapctl built for goos, the Go
// standard library last.
func Ctl(goos string) []Part {
	var out []Part
	for _, p := range ctl {
		if p.GOOS == "" || p.GOOS == goos {
			out = append(out, p)
		}
	}
	return out
}
