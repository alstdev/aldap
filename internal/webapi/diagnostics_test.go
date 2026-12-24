package webapi

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/diag"
)

// TestRouteTable_Diagnostics: the diagnostic bundle is of level 3 and asks
// for a fresh code (SPEC §33.3, §33.8).
func TestRouteTable_Diagnostics(t *testing.T) {
	n := 0
	for _, rt := range Routes() {
		if rt.Path != adminPrefix+"diagnostics" {
			continue
		}
		n++
		if rt.Method != http.MethodGet || rt.MinRole != admin || !rt.Session || !rt.Permit || !rt.Sensitive || rt.App != AppAdmin || rt.Level() != Level3 {
			t.Errorf("%+v", rt)
		}
	}
	if n != 1 {
		t.Errorf("%d routes of the diagnostic bundle", n)
	}
}

// untar reads the files of a gzip tar archive.
func untar(t *testing.T, data []byte) map[string][]byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(zr)
	out := map[string][]byte{}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[strings.TrimPrefix(h.Name, "aldap-bundle/")] = b
	}
}

// TestDiagnostics_Download is TESTING.md 284: the bundle comes with the
// permission of the server and a fresh code; the people its events name
// get an export in the log of actions with personal data; the download
// is an admin action; the operator is refused.
func TestDiagnostics_Download(t *testing.T) {
	e, p, ls := permitEnv(t, 1)
	op := e.sessionAs("op", config.RoleOperator)
	if r := e.as(op, http.MethodGet, "diagnostics", nil); r.status != http.StatusForbidden || r.code() != "forbidden" {
		t.Fatalf("operator: %d %s", r.status, r.body)
	}
	if r := e.as(ls[0], http.MethodGet, "diagnostics", nil); r.status != http.StatusForbidden || r.code() != "permit_required" {
		t.Fatalf("without the permission: %d %s", r.status, r.body)
	}
	if _, err := e.s.ApproveRequest(context.Background(), e.askCode(ls[0]), 0, "ipc"); err != nil {
		t.Fatal(err)
	}
	e.pass(ls[0], e.web.Admin.StepUpAfter.D()+1)
	if r := e.as(ls[0], http.MethodGet, "diagnostics", nil); r.status != http.StatusForbidden || r.code() != "step_up_required" {
		t.Fatalf("without a fresh code: %d %s", r.status, r.body)
	}
	if len(p.noted()) != 0 || len(p.people) != 0 {
		t.Fatalf("the core was asked: %v %v", p.noted(), p.people)
	}
	if r := e.as(ls[0], http.MethodPost, "step-up", StepUpRequest{Code: e.codeOf(aliceSecret)}); r.status != http.StatusOK {
		t.Fatalf("step-up: %d %s", r.status, r.body)
	}
	r := e.as(ls[0], http.MethodGet, "diagnostics", nil)
	if r.status != http.StatusOK || r.header.Get("Content-Type") != "application/gzip" ||
		!strings.Contains(r.header.Get("Content-Disposition"), `filename="`+diag.FileName+`"`) {
		t.Fatalf("download: %d %v", r.status, r.header)
	}
	files := untar(t, r.body)
	var man diag.Manifest
	if err := json.Unmarshal(files["manifest.json"], &man); err != nil {
		t.Fatalf("manifest: %v %s", err, files["manifest.json"])
	}
	if man.Transport != diag.TransportConsole || man.Aldapctl != "" || man.Errors["metrics.txt"] == "" || len(man.Files) != 2 ||
		string(files["status.json"]) != "{}\n" {
		t.Fatalf("the bundle: %+v %q", man, files)
	}
	if got := p.noted(); len(got) != 1 || got[0] != "diagnostics 10000" {
		t.Fatalf("calls: %q", got)
	}
	if len(p.people) != 1 || p.people[0] != "export diagnostics dan|admin0" {
		t.Fatalf("the log of personal data: %q", p.people)
	}
	if got := e.actionsOf(ActionDiagnosticsDownload); len(got) != 1 || got[0].Data["by"] != "admin0" {
		t.Fatalf("admin_action diagnostics_download: %+v", got)
	}
	// A core that cannot collect the bundle writes nothing into the log.
	p.reset()
	p.mu.Lock()
	p.people = nil
	p.err = api.ErrUnavailable
	p.mu.Unlock()
	if r := e.as(ls[0], http.MethodGet, "diagnostics", nil); r.status != http.StatusServiceUnavailable || len(p.people) != 0 {
		t.Fatalf("an unavailable core: %d %s %q", r.status, r.body, p.people)
	}
	// Without the entries in the log the file is not handed out.
	p.mu.Lock()
	p.err, p.logErr = nil, api.ErrUnavailable
	p.mu.Unlock()
	if r := e.as(ls[0], http.MethodGet, "diagnostics", nil); r.status != http.StatusServiceUnavailable || strings.Contains(string(r.body), "dan") {
		t.Fatalf("without the log: %d %s", r.status, r.body)
	}
	if got := e.actionsOf(ActionDiagnosticsDownload); len(got) != 1 {
		t.Errorf("admin_action of a refused file: %+v", got)
	}
}
