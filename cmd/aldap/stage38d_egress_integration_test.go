//go:build integration

package main

import (
	"context"
	"net/http"
	"slices"
	"testing"

	"aldap/internal/api"
)

// TestStage38d_WebContainers is TESTING.md 474 for the core: what a web
// container tells of its limit is in the overview of the console and in the
// status of the API, by its name and page; one that did not call is not
// listed.
func TestStage38d_WebContainers(t *testing.T) {
	p := startPanel(t, "vault", pageClient(t))
	told := func(want ...api.WebContainer) {
		t.Helper()
		ov, err := p.ctl.Overview(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ov.WebContainers, want) {
			t.Errorf("the overview has %+v, want %+v", ov.WebContainers, want)
		}
		if got := p.ctl.WebContainers(); !slices.Equal(got, want) {
			t.Errorf("the status has %+v, want %+v", got, want)
		}
	}
	told()
	page := func(state string) {
		t.Helper()
		if status, body := p.call(t, http.MethodGet, "/v1/web/portal/info", webCall{token: tPageToken, egress: state}); status != http.StatusOK {
			t.Fatalf("info: %d %s", status, body)
		}
	}
	page("tcp_udp")
	told(api.WebContainer{Name: "page", App: "portal", Egress: "tcp_udp"})
	// The container started again on an older kernel.
	page("none")
	told(api.WebContainer{Name: "page", App: "portal", Egress: "none"})
}
