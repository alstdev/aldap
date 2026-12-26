package main

import (
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"aldap/internal/egress"
	"aldap/internal/web/core"
)

// TestMain keeps the test process free: a limit of one role would hold for
// the roles of every other test.
func TestMain(m *testing.M) {
	limitEgress = func(egress.Rule) (egress.State, error) { return egress.None, egress.ErrUnsupported }
	os.Exit(m.Run())
}

func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// TestLimitConnections_Told covers TESTING.md 474 for what people learn:
// the log says what is limited, a warning when it is not all, and every call
// tells the core. The pages are served in each case.
func TestLimitConnections_Told(t *testing.T) {
	was := limitEgress
	t.Cleanup(func() { limitEgress = was })
	for _, c := range []struct {
		name, url string
		state     egress.State
		err       error
		told      string
		log       string
	}{
		{"all", "https://aldap:8637", egress.All, nil, "tcp_udp", `level=INFO msg="outgoing connections are limited to the port of the core" limited=tcp_udp port=8637`},
		{"no rules for UDP", "https://aldap:8637", egress.TCP, nil, "tcp", `level=INFO msg="outgoing connections are limited to the port of the core" limited=tcp port=8637`},
		{"in part", "https://aldap:8637", egress.TCP, errors.New("seccomp: no"), "none", `level=WARN msg="outgoing connections are limited in part" limited=tcp port=8637 err="seccomp: no"`},
		{"an old kernel", "https://aldap:8637", egress.None, egress.ErrUnsupported, "none", `level=WARN msg="outgoing connections are not limited`},
	} {
		var asked []egress.Rule
		limitEgress = func(r egress.Rule) (egress.State, error) { asked = append(asked, r); return c.state, c.err }
		var told []string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			told = append(told, r.Header.Get("X-Aldap-Web-Egress"))
			_, _ = io.WriteString(w, "{}")
		}))
		client, err := core.New(core.Options{URL: srv.URL, CA: pemOf(srv.Certificate().Raw), Token: testToken})
		if err != nil {
			t.Fatal(err)
		}
		var logs output
		limitConnections(c.url, client, slog.New(slog.NewTextHandler(&logs, nil)))
		if _, err := client.PortalInfo(t.Context(), core.Caller{}); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
		srv.Close()
		if len(asked) != 1 || asked[0] != (egress.Rule{Port: 8637, Names: true}) {
			t.Errorf("%s: asked for %+v", c.name, asked)
		}
		if len(told) != 1 || told[0] != c.told {
			t.Errorf("%s: the core is told %q, want %q", c.name, told, c.told)
		}
		if !strings.Contains(logs.String(), c.log) {
			t.Errorf("%s: the log is %q, want %q", c.name, logs.String(), c.log)
		}
	}
}
