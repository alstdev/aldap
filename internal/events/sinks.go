package events

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// WriterSink writes records as JSON lines to w (the stdout sink).
type WriterSink struct {
	W io.Writer
}

// Write implements RecordSink.
func (s *WriterSink) Write(_ context.Context, batch []Record) error {
	buf := make([]byte, 0, 512*len(batch))
	for _, r := range batch {
		buf = append(buf, r.JSON()...)
		buf = append(buf, '\n')
	}
	_, err := s.W.Write(buf)
	return err
}

// Close implements RecordSink; stdout is never closed.
func (s *WriterSink) Close() error { return nil }

// FileSink appends JSON lines to a file and rotates it by size
// ([events.file]): path → path.1(.gz) … path.<max_files>(.gz), and by day
// with a term (filedays.go). Every line has its number and the hash of the
// line before (filechain.go).
type FileSink struct {
	Path     string
	MaxBytes int64
	MaxFiles int
	Compress bool

	mu   sync.Mutex
	f    *os.File
	size int64
	// days is the term of the files (KeepDays), day the day of the first
	// line of the file.
	days func() int
	day  string
	// gone counts the files deleted because of their age that no event told
	// of yet, noted is the ID of the last such event that is in the file
	// already (Tidy).
	gone  int
	noted string
	// uses counts the owners of the sink: across a reload the old and the
	// new sinks of the bus are one while the file is the same.
	uses int
	fileChain
}

// NewFileSink opens (or creates, 0600) the file in append mode.
func NewFileSink(path string, maxMB, maxFiles int, compress bool) (*FileSink, error) {
	if maxFiles <= 0 {
		maxFiles = 10
	}
	s := &FileSink{Path: path, MaxBytes: int64(maxMB) << 20, MaxFiles: maxFiles, Compress: compress, uses: 1}
	if err := s.open(); err != nil {
		return nil, err
	}
	if err := s.resume(); err != nil {
		closeQuietly(s.f)
		return nil, err
	}
	return s, nil
}

// use counts one more owner of the sink, which closes it too.
func (s *FileSink) use() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.uses++
}

// follow takes the settings of a reload that names the same file.
func (s *FileSink) follow(maxMB, maxFiles int, compress bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if maxFiles <= 0 {
		maxFiles = 10
	}
	s.MaxBytes, s.MaxFiles, s.Compress = int64(maxMB)<<20, maxFiles, compress
}

func (s *FileSink) open() error {
	// Never append events through a link or to a device/FIFO/directory:
	// the path must be absent or a regular file (also guards the CA key or
	// the configuration against being named here).
	if fi, err := os.Lstat(s.Path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("events: open %s: not a regular file (%s)", s.Path, fi.Mode().Type())
	}
	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("events: open %s: %w", s.Path, err)
	}
	st, err := f.Stat()
	if err != nil {
		closeQuietly(f)
		return fmt.Errorf("events: stat %s: %w", s.Path, err)
	}
	s.f, s.size = f, st.Size()
	return nil
}

// Write implements RecordSink.
func (s *FileSink) Write(_ context.Context, batch []Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		if err := s.open(); err != nil {
			return err
		}
	}
	for i := range batch {
		if s.noted != "" && batch[i].ID == s.noted {
			continue
		}
		if err := s.write(batch[i].JSON(), batch[i].Time); err != nil {
			return &PartialError{Written: i, Err: err}
		}
	}
	return nil
}

// write adds the line of a record of the time at; the caller holds mu.
func (s *FileSink) write(raw []byte, at time.Time) error {
	line := s.line(raw)
	full := s.MaxBytes > 0 && s.size+int64(len(line)) > s.MaxBytes
	over := s.days != nil && s.day != "" && dayOf(at) > s.day
	if s.size > 0 && (full || over) && s.readers == 0 {
		if err := s.rotate(at); err != nil {
			return err
		}
		line = s.line(raw)
	}
	if s.size == 0 {
		s.day = dayOf(at)
	}
	n, err := s.f.Write(line)
	if err != nil {
		// Half a line: it goes again, or the next line stands after it.
		if n > 0 && s.f.Truncate(s.size) != nil {
			s.size, s.tail = s.size+int64(n), true
		}
		return fmt.Errorf("events: write %s: %w", s.Path, err)
	}
	s.size += int64(n)
	s.written(line)
	return nil
}

// rotated names the i-th rotated file, as the setting wants it.
func (s *FileSink) rotated(i int) string {
	name := s.Path + "." + strconv.Itoa(i)
	if s.Compress {
		name += ".gz"
	}
	return name
}

// kept names the i-th rotated file as it is there, compressed or not; ""
// without one.
func (s *FileSink) kept(i int) string {
	for _, end := range []string{"", ".gz"} {
		name := s.Path + "." + strconv.Itoa(i) + end
		if fi, err := os.Lstat(name); err == nil && fi.Mode().IsRegular() {
			return name
		}
	}
	return ""
}

// rotate closes the current file, shifts the older ones, deletes those past
// the term at now and reopens.
func (s *FileSink) rotate(now time.Time) error {
	if err := s.f.Close(); err != nil {
		return fmt.Errorf("events: close %s: %w", s.Path, err)
	}
	s.f = nil
	for name := s.kept(s.MaxFiles); name != ""; name = s.kept(s.MaxFiles) {
		if err := os.Remove(name); err != nil {
			return fmt.Errorf("events: rotate: %w", err)
		}
	}
	for i := s.MaxFiles - 1; i >= 1; i-- {
		// A file rotated before events.file.compress changed goes along.
		if name := s.kept(i); name != "" {
			next := s.Path + "." + strconv.Itoa(i+1) + strings.TrimPrefix(name, s.Path+"."+strconv.Itoa(i))
			if err := os.Rename(name, next); err != nil {
				return fmt.Errorf("events: rotate: %w", err)
			}
		}
	}
	if s.Compress {
		if err := gzipFile(s.Path, s.rotated(1)); err != nil {
			return err
		}
		if err := os.Remove(s.Path); err != nil {
			return fmt.Errorf("events: rotate: %w", err)
		}
	} else if err := os.Rename(s.Path, s.rotated(1)); err != nil {
		return fmt.Errorf("events: rotate: %w", err)
	}
	if err := s.expire(now); err != nil {
		return err
	}
	if err := s.open(); err != nil {
		return err
	}
	s.day = ""
	return s.findFirst()
}

// gzipFile compresses src into dst (0600).
func gzipFile(src, dst string) error {
	in, err := os.Open(src) //nolint:gosec // G304: a rotated file of events, named by the sink
	if err != nil {
		return fmt.Errorf("events: compress: %w", err)
	}
	defer closeQuietly(in)
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // G304: a rotated file of events, named by the sink
	if err != nil {
		return fmt.Errorf("events: compress: %w", err)
	}
	gz := gzip.NewWriter(out)
	gz.Name = filepath.Base(src)
	if _, err := io.Copy(gz, in); err != nil {
		closeQuietly(out)
		return fmt.Errorf("events: compress: %w", err)
	}
	if err := gz.Close(); err != nil {
		closeQuietly(out)
		return fmt.Errorf("events: compress: %w", err)
	}
	// The file is removed once its copy is on the disk.
	if err := out.Sync(); err != nil {
		closeQuietly(out)
		return fmt.Errorf("events: compress: %w", err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("events: compress: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		return fmt.Errorf("events: compress: %w", err)
	}
	return nil
}

// closeQuietly closes c; the error is irrelevant on an abandoned handle.
func closeQuietly(c io.Closer) {
	if err := c.Close(); err != nil {
		slog.Default().Debug("events: close failed", "err", err)
	}
}

// Close implements RecordSink.
func (s *FileSink) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.uses--; s.uses > 0 || s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
