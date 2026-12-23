package main

import (
	"runtime"
	"strings"
	"testing"

	"aldap/internal/licenses"
)

// TestLicensesCommand: aldapctl licenses lists the ALDAP license and both
// lists of third-party parts (aldapctl itself and the admin console), the
// same lists internal/licenses checks against the builds; --text prints
// every text and NOTICE in full. The command needs no daemon.
func TestLicensesCommand(t *testing.T) {
	own := licenses.Own.Text()
	lists := [][]licenses.Part{licenses.Ctl(runtime.GOOS), licenses.Web()}

	r := runApp(t, "", false, "licenses")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("licenses: code %d, stderr %q", r.code, r.stderr)
	}
	if !strings.HasPrefix(r.stdout, "Insigno: MIT License, "+licenses.Copyright(own)+"\n") {
		t.Errorf("own license line: %q", firstLine(r.stdout))
	}
	for _, h := range []string{"Third-party parts of aldapctl (" + runtime.GOOS + ")", "Third-party parts of the admin console"} {
		if !strings.Contains(r.stdout, "\n"+h) {
			t.Errorf("no heading %q", h)
		}
	}
	ctl, web, _ := strings.Cut(r.stdout, "Third-party parts of the admin console")
	for i, section := range []string{ctl, web} {
		for _, p := range lists[i] {
			if !strings.Contains(section, partName(p)) || !strings.Contains(section, p.License) {
				t.Errorf("list %d: no %s (%s)", i, partName(p), p.License)
			}
		}
	}
	if strings.Contains(r.stdout, "Permission is hereby granted") || strings.Contains(r.stdout, "Redistribution and use") {
		t.Error("full texts printed without --text")
	}

	r = runApp(t, "", false, "licenses", "--text")
	if r.code != 0 || r.stderr != "" {
		t.Fatalf("licenses --text: code %d, stderr %q", r.code, r.stderr)
	}
	if !strings.Contains(r.stdout, own) {
		t.Error("--text: no Insigno license text")
	}
	for _, list := range lists {
		for _, p := range list {
			if !strings.Contains(r.stdout, p.Text()) {
				t.Errorf("--text: no text of %s", partName(p))
			}
			if n := p.Notice(); n != "" && !strings.Contains(r.stdout, "NOTICE of "+partName(p)+":\n\n"+n) {
				t.Errorf("--text: no NOTICE of %s", partName(p))
			}
		}
	}

	if r := runApp(t, "", false, "licenses", "--out", "x"); r.code != 2 {
		t.Errorf("licenses --out: code %d, want the usage error", r.code)
	}
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}
