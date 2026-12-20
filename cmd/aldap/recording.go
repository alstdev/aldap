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

// recordingReader is an open file of a recording cut at the end of its
// last whole line when it was opened: what the recorder writes later is
// neither read for the people it names nor sent.
type recordingReader struct {
	*io.SectionReader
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
	f, err := os.Open(path)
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
	end, err := wholeLines(f, got.Size())
	if err != nil {
		_ = f.Close() //nolint:errcheck // read only
		return nil, fmt.Errorf("file %d of the recording of %q: %w", index, name, err)
	}
	return recordingReader{SectionReader: io.NewSectionReader(f, 0, end), f: f}, nil
}

// wholeLines returns the length of the part of the first size bytes of f
// that ends with a line break: a line still being written is cut off.
func wholeLines(f io.ReaderAt, size int64) (int64, error) {
	buf := make([]byte, 4096)
	for end := size; end > 0; {
		start := max(end-int64(len(buf)), 0)
		chunk := buf[:end-start]
		if _, err := f.ReadAt(chunk, start); err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		for i := len(chunk) - 1; i >= 0; i-- {
			if chunk[i] == '\n' {
				return start + int64(i) + 1, nil
			}
		}
		end = start
	}
	return 0, nil
}

// RecordingPeople implements webapi.Panel: the people of the DNs get the
// action in the log of actions with personal data. A DN is a person when
// it is a user of the copy of the profile or the virtual DN of an account
// of the copies; other DNs (groups, entries without a copy) name no one.
func (c *controller) RecordingPeople(ctx context.Context, name string, dns []string, act string) {
	d := c.daemon()
	for _, key := range d.recordingKeys(name, dns) {
		d.recordData(ctx, key, privacy.LogEntry{Action: act, What: []string{webapi.WhatRecording}})
	}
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
		if kind, rdn, err := rules.ClassifyBase(dn); err == nil && kind == profile.BaseUser {
			if ca, err := d.findCopyAccount(rdn); err == nil && !ca.acct.NoID {
				add(ca.acct.Key())
			}
		}
	}
	return keys
}
