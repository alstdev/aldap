package record

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"time"
)

// ErrNotRecording refuses a file that exists and is not a recording:
// ALDAP writes and gives out only files it recorded itself.
var ErrNotRecording = errors.New("the file exists and is not a recording")

// isLine reports whether line is one search as Line writes it.
func isLine(line []byte) bool {
	var s Search
	if json.Unmarshal(line, &s) != nil || s.Filter == "" || s.Scope == "" {
		return false
	}
	_, err := time.Parse(time.RFC3339Nano, s.TS)
	return err == nil
}

// CheckFile refuses a file that exists, is not empty and does not start
// with a line of a recording. A file that does not exist is fine.
func CheckFile(path string) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("record: %w", err)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("record: %s: %w", path, ErrNotRegular)
	case fi.Size() == 0:
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the recording of the configuration; its kind is checked above
	if err != nil {
		return fmt.Errorf("record: open %s: %w", path, err)
	}
	defer f.Close() //nolint:errcheck // read only
	br := bufio.NewReaderSize(io.LimitReader(f, MaxLine+1), 64<<10)
	line, err := br.ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("record: read %s: %w", path, err)
	}
	if !isLine(line) {
		return fmt.Errorf("record: %s: %w", path, ErrNotRecording)
	}
	return nil
}

// part is a run of whole lines of a recording in a file: from is where it
// starts in the file, at where it starts in what Lines reads.
type part struct{ from, at, size int64 }

// Lines reads only the lines of a recording in a file: anything else in
// it is left out.
type Lines struct {
	r     io.ReaderAt
	parts []part
	size  int64
	pos   int64
}

// NewLines finds the lines of a recording in the first size bytes of r. A
// last line without its end, still being written, is left out.
func NewLines(r io.ReaderAt, size int64) (*Lines, error) {
	l := &Lines{r: r}
	br := bufio.NewReaderSize(io.NewSectionReader(r, 0, size), 64<<10)
	var line []byte
	var start, off int64
	long := false
	for {
		chunk, err := br.ReadSlice('\n')
		off += int64(len(chunk))
		if long = long || len(line)+len(chunk) > MaxLine+1; !long {
			line = append(line, chunk...)
		}
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			return l, nil
		case err != nil:
			return nil, fmt.Errorf("read the recording: %w", err)
		}
		if !long && isLine(line) {
			l.add(start, off-start)
		}
		line, long, start = line[:0], false, off
	}
}

func (l *Lines) add(from, size int64) {
	if n := len(l.parts); n > 0 && l.parts[n-1].from+l.parts[n-1].size == from {
		l.parts[n-1].size += size
	} else {
		l.parts = append(l.parts, part{from: from, at: l.size, size: size})
	}
	l.size += size
}

// Size returns the number of bytes l reads.
func (l *Lines) Size() int64 { return l.size }

// Read implements io.Reader.
func (l *Lines) Read(p []byte) (int, error) {
	if l.pos >= l.size {
		return 0, io.EOF
	}
	i := sort.Search(len(l.parts), func(i int) bool { return l.parts[i].at+l.parts[i].size > l.pos })
	in := l.pos - l.parts[i].at
	if left := l.parts[i].size - in; int64(len(p)) > left {
		p = p[:left]
	}
	n, err := l.r.ReadAt(p, l.parts[i].from+in)
	l.pos += int64(n)
	if n > 0 && errors.Is(err, io.EOF) {
		err = nil
	}
	return n, err
}

// Seek implements io.Seeker.
func (l *Lines) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += l.pos
	case io.SeekEnd:
		offset += l.size
	}
	if offset < 0 {
		return 0, errors.New("record: seek before the start")
	}
	l.pos = offset
	return offset, nil
}
