package core

import (
	"context"
	"io"
	"net/http"
)

// DiagnosticsFileName names a downloaded diagnostic bundle, as aldapctl
// bundle names it.
const DiagnosticsFileName = "aldap-bundle.tgz"

// AdminDiagnostics opens the diagnostic bundle of the core, a gzip tar
// archive: it needs the permission of the server and a fresh 2FA code
// (ErrStepUp). The caller copies the archive and closes it; the copy has
// ImportTimeout.
func (c *Client) AdminDiagnostics(ctx context.Context, who Caller) (io.ReadCloser, error) {
	resp, err := c.open(ctx, c.long, who, http.MethodGet, adminPrefix+"diagnostics", "", nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}
