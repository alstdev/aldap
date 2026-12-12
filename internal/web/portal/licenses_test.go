package portal

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestLicenses_Page: the page needs no session, shows the program, every
// component and its license text, and leads back.
func TestLicenses_Page(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	r := e.get(pathLicenses)
	if r.Code != http.StatusOK {
		t.Fatalf("status %d", r.Code)
	}
	e.has(r, "licenses.title", "licenses.lead.page", "licenses.own", "licenses.third", "licenses.go", "portal.licenses.back")
	for _, want := range []string{
		"ALDAP", "Copyright (c) 2026 ALDAP contributors", "Permission is hereby granted, free of charge",
		`<span class="mono">github.com/BurntSushi/toml</span>`, "Copyright (c) 2013 TOML authors", "Copyright 2009 The Go Authors.",
		`<a class="link link-start" href="/">`,
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if n := strings.Count(r.body, `<details class="license">`); n != 4 {
		t.Errorf("%d license texts, want 4", n)
	}
	// The page is its own destination: it carries no link to itself.
	if strings.Contains(r.body, `class="foot"`) {
		t.Error("the page of the licenses links to itself")
	}
	// The page works while the core is away: the licenses are in the
	// container.
	e.core.failWith("info", core.ErrUnavailable)
	e.set(func() { e.now = e.now.Add(2 * infoTTL) })
	if r := e.get(pathLicenses); r.Code != http.StatusOK || !strings.Contains(r.body, "Copyright 2009 The Go Authors.") {
		t.Errorf("without the core: status %d", r.Code)
	}
	if r := e.post(pathLicenses, nil); r.Code != http.StatusNotFound {
		t.Errorf("POST: status %d, want 404", r.Code)
	}
}

// TestLicenses_FooterLink: every other page leads to the licenses.
func TestLicenses_FooterLink(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	link := `<a href="/licenses">` + e.text("licenses.title") + `</a></footer>`
	pages := map[string]resp{
		"sign-in":      e.get(pathSignIn),
		"link":         e.get(pathLink),
		"new password": e.post(pathLink, linkForm(testUser, testLink)),
		"not found":    e.get("/nowhere"),
	}
	e.signIn()
	pages["account"] = e.get(pathHome)
	for name, r := range pages {
		if strings.Count(r.body, link) != 1 {
			t.Errorf("%s: no link to the licenses", name)
		}
	}
}
