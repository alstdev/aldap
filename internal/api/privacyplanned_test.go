package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"aldap/internal/privacy"
)

// TestPlanned_Refusals: a confirmation of the held deletion that is refused
// says why by its code.
func TestPlanned_Refusals(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{privacy.ErrHeldChanged, http.StatusConflict, "held_changed"},
		{privacy.ErrCopiesStale, http.StatusServiceUnavailable, "copies_stale"},
		{ErrStoreLocked, http.StatusServiceUnavailable, "store_locked"},
		{privacy.ErrNotFound, http.StatusNotFound, "not_found"},
	} {
		w := httptest.NewRecorder()
		plannedError(w, fmt.Errorf("confirm: %w", tc.err))
		if got := decode[struct {
			Code string `json:"code"`
		}](t, w); w.Code != tc.status || got.Code != tc.code {
			t.Errorf("%v: %d %q, want %d %q", tc.err, w.Code, got.Code, tc.status, tc.code)
		}
	}
}
