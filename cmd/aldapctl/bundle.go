package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"time"

	"aldap/internal/diag"
)

// collectBundle reads every part from the API; a failing part is noted in
// the manifest, an unreachable daemon fails the bundle.
func collectBundle(s *session, c *client, nEvents int) ([]diag.File, diag.Manifest, error) {
	ctx := s.ctx()
	man := diag.Manifest{Format: diag.Format, Created: s.app.now().UTC().Format(time.RFC3339), Aldapctl: versionLine(),
		Transport: yesNo(c.token == "", diag.TransportIPC, diag.TransportTCP), Errors: map[string]string{}}
	var files []diag.File
	add := func(name string, data []byte) { files = append(files, diag.File{Name: name, Data: data}) }
	note := func(name string, err error) { man.Errors[name] = err.Error() }
	jsonFile := func(name string, v any) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			note(name, err)
			return
		}
		add(name, append(b, '\n'))
	}

	st, err := c.Status(ctx)
	if err != nil {
		return nil, man, err
	}
	jsonFile("status.json", st)
	jsonFile("version.json", map[string]string{
		"aldapctl": versionLine(), "aldapctl_go": runtime.Version(),
		"aldap": st.Version, "aldap_go": st.GoVersion,
	})
	health := map[string]any{}
	for _, p := range []string{"/healthz", "/readyz"} {
		code, body, err := c.Health(ctx, p)
		if err != nil {
			note("health.json", err)
			continue
		}
		var v any
		if json.Unmarshal(body, &v) != nil {
			v = strings.TrimSpace(string(body))
		}
		health[strings.TrimPrefix(p, "/")] = map[string]any{"status": code, "body": v}
	}
	jsonFile("health.json", health)
	if ups, err := c.Upstreams(ctx); err != nil {
		note("upstreams.json", err)
	} else {
		jsonFile("upstreams.json", ups)
	}
	if ps, err := c.Profiles(ctx); err != nil {
		note("profiles.json", err)
	} else {
		jsonFile("profiles.json", ps)
	}
	if text, err := c.ConfigGet(ctx); err != nil {
		note("config.toml", err)
	} else if red, err := diag.RedactTOML(text); err != nil {
		note("config.toml", err)
	} else {
		add("config.toml", red)
	}
	if ev, err := bundleEvents(s, c, st.EventsSeq, nEvents); err != nil {
		note("events.jsonl", err)
	} else {
		add("events.jsonl", ev)
	}
	if m, err := c.Metrics(ctx); err != nil {
		note("metrics.txt", err)
	} else {
		add("metrics.txt", m)
	}
	return files, man, nil
}

// bundleEvents returns the last n buffered events as JSON lines with
// secret keys masked.
func bundleEvents(s *session, c *client, seq uint64, n int) ([]byte, error) {
	var since uint64
	if seq > uint64(n) { //nolint:gosec // n is 1..10000
		since = seq - uint64(n) //nolint:gosec // see above
	}
	// The server records whose data leaves in the file.
	q := afterQuery(since, n, nil)
	q.Set("bundle", "true")
	raw, _, err := c.EventsRaw(s.ctx(), q)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, r := range raw {
		red, err := diag.RedactJSON(r)
		if err != nil {
			return nil, fmt.Errorf("decode event: %w", err)
		}
		b.Write(red)
		b.WriteByte('\n')
	}
	return b.Bytes(), nil
}

func cmdBundle(s *session, _ []string) error {
	if s.o.out == "" {
		s.o.out = diag.FileName
	}
	if s.o.nEvents < 1 || s.o.nEvents > diag.MaxEvents {
		return usagef("bundle: --events must be 1–%d", diag.MaxEvents)
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	files, man, err := collectBundle(s, c, s.o.nEvents)
	if err != nil {
		return err
	}
	data, err := diag.Write(files, man, c.token, s.app.now())
	if err != nil {
		return fmt.Errorf("bundle: %w", err)
	}
	if err := s.writeOut(data); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "wrote %s (%d files", s.o.out, len(files)+1)
	if len(man.Errors) > 0 {
		fmt.Fprintf(s.out(), ", %d parts failed: see manifest.json", len(man.Errors))
	}
	fmt.Fprintln(s.out(), ")")
	return nil
}
