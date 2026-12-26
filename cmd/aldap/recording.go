package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"aldap/internal/api"
	"aldap/internal/privacy"
	"aldap/internal/profile"
	"aldap/internal/record"
	"aldap/internal/vdir"
	"aldap/internal/webapi"
)

// Recording implements webapi.Panel: the state and the files of the
// recording of a profile, never their paths.
func (c *controller) Recording(_ context.Context, name string) (webapi.Recording, error) {
	d := c.daemon()
	p, ok := d.cfg.Profiles[name]
	if !ok {
		return webapi.Recording{}, fmt.Errorf("profile %q: %w", name, api.ErrNotFound)
	}
	out := webapi.Recording{Profile: name, Files: []webapi.RecordingFile{}}
	sp := d.served(name)
	if sp == nil || sp.rec == nil {
		return out, nil
	}
	out.File, out.On = true, sp.rec.rec.On()
	for i := 0; i <= p.Record.MaxFiles; i++ {
		fi, err := os.Lstat(recordingFile(sp.rec.rec.Path(), i))
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		out.Files = append(out.Files, webapi.RecordingFile{Index: i, Bytes: fi.Size(), Modified: fi.ModTime().UTC()})
	}
	return out, nil
}

// recordingFile names file i of a recording: 0 the file being written.
func recordingFile(path string, i int) string {
	if i == 0 {
		return path
	}
	return record.Rotated(path, i)
}

// recordingReader is an open file of a recording, cut at the end of its
// last whole line when it was opened: what the recorder writes later is
// neither read for the people it names nor sent. Only the lines of a
// recording are read, whatever else the file holds.
type recordingReader struct {
	*record.Lines
	f *os.File
}

func (r recordingReader) Close() error { return r.f.Close() }

// RecordingOpen implements webapi.Panel: a regular file of the recording
// only, never through a link.
func (c *controller) RecordingOpen(_ context.Context, name string, index int) (io.ReadSeekCloser, error) {
	d := c.daemon()
	p, ok := d.cfg.Profiles[name]
	if !ok {
		return nil, fmt.Errorf("profile %q: %w", name, api.ErrNotFound)
	}
	sp := d.served(name)
	if sp == nil || sp.rec == nil {
		return nil, fmt.Errorf("profile %q: %w", name, api.ErrNoRecordFile)
	}
	missing := fmt.Errorf("file %d of the recording of %q: %w", index, name, api.ErrNotFound)
	if index < 0 || index > p.Record.MaxFiles {
		return nil, missing
	}
	path := recordingFile(sp.rec.rec.Path(), index)
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, missing
	}
	f, err := os.Open(path) //nolint:gosec // G304: a file of the recording named by its number; checked as a regular file before and after
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, missing
		}
		return nil, fmt.Errorf("file %d of the recording of %q: %w", index, name, err)
	}
	got, err := f.Stat()
	if err != nil || !os.SameFile(fi, got) {
		_ = f.Close() //nolint:errcheck // read only
		return nil, missing
	}
	lines, err := record.NewLines(f, got.Size())
	if err != nil {
		_ = f.Close() //nolint:errcheck // read only
		return nil, fmt.Errorf("file %d of the recording of %q: %w", index, name, err)
	}
	if lines.Size() == 0 && got.Size() > 0 {
		// Not a recording, or one whose first line is still being written.
		_ = f.Close() //nolint:errcheck // read only
		return nil, missing
	}
	return recordingReader{Lines: lines, f: f}, nil
}

// RecordingPeople implements webapi.Panel: the people of the DNs get the
// action in the log of actions with personal data. A DN is a person when
// it is a user of the copy of the profile or the virtual DN of an account
// of the copies; other DNs (groups, entries without a copy) name no one.
func (c *controller) RecordingPeople(ctx context.Context, name string, dns []string, act string) error {
	d := c.daemon()
	return d.recordRead(ctx, privacy.LogEntry{Action: act, What: []string{webapi.WhatRecording}}, d.recordingKeys(name, dns)...)
}

// recordingKeys returns the account keys the DNs of a recording of a
// profile denote, each once, in the order of the DNs.
func (d *daemon) recordingKeys(name string, dns []string) []string {
	data, haveCopy := d.copyOf(name)
	var rules *profile.Rules
	if sp := d.served(name); sp != nil && sp.dir != nil {
		rules = sp.dir.Rules()
	}
	seen := map[string]bool{}
	var keys []string
	add := func(key string) {
		if key != "" && !seen[key] {
			seen[key] = true
			keys = append(keys, key)
		}
	}
	for _, dn := range dns {
		if haveCopy {
			if a, ok := vdir.ReplicaAccountByDN(data, dn); ok {
				if !a.NoID {
					add(a.Key())
				}
				continue
			}
		}
		if rules == nil {
			continue
		}
		if kind, leaf, err := rules.ClassifyBase(dn); err == nil && kind == profile.BaseUser {
			if ca, err := d.findCopyAccount(leaf.Name); err == nil && !ca.acct.NoID {
				add(ca.acct.Key())
			}
		}
	}
	return keys
}
