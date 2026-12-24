package chain

// This file: a file of lines outside the store that is only added to: the
// seals and the list of ended accesses. Whoever reads it checks what a
// line says.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// unfinished ends a line whose write broke off: the next line stands after
// it, and the broken one does not count.
const unfinished = " !"

// Lines is such a file, open for more lines.
type Lines struct {
	f *os.File
	// tail tells that the last line has no end.
	tail bool
}

// OpenLines opens the file name of dir and gives every whole line to each.
// A file larger than limit is refused. With create the file is made when
// it is not there and takes more lines; the directory is never made.
// Without create the file is closed again, and one that is not there is
// os.ErrNotExist when the directory is there: a volume that is not mounted
// is not an empty one.
func OpenLines(dir, name string, limit int64, create bool, each func(line string)) (*Lines, error) {
	path := filepath.Join(dir, name)
	flag := os.O_RDONLY
	if create {
		flag = os.O_RDWR | os.O_APPEND
	}
	before, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && create:
		flag |= os.O_CREATE | os.O_EXCL
	case errors.Is(err, os.ErrNotExist):
		if fi, statErr := os.Stat(dir); statErr != nil {
			return nil, fmt.Errorf("no directory: %v", statErr) //nolint:errorlint // a missing volume is not a missing file
		} else if !fi.IsDir() {
			return nil, fmt.Errorf("%s is not a directory", dir)
		}
		return nil, err
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.OpenFile(path, flag, 0o600) //nolint:gosec // G304: the caller names the file; its kind is checked before and after
	if err != nil {
		return nil, err
	}
	l := &Lines{f: f}
	if err := l.read(before, limit, each); err != nil {
		_ = f.Close() //nolint:errcheck // the first error is the one to report
		return nil, err
	}
	if before == nil {
		if d, err := os.Open(dir); err == nil { //nolint:gosec // G304: the directory of the file, opened to sync it
			_ = d.Sync()  //nolint:errcheck // not supported everywhere
			_ = d.Close() //nolint:errcheck // read only
		}
	}
	if !create {
		return l, l.Close()
	}
	return l, nil
}

// read reads the lines; before is the file as it was found.
func (l *Lines) read(before os.FileInfo, limit int64, each func(string)) error {
	fi, err := l.f.Stat()
	if err != nil {
		return err
	}
	if before != nil && !os.SameFile(before, fi) {
		return errors.New("the file was replaced while it was opened")
	}
	if fi.Size() > limit {
		return fmt.Errorf("the file has %d bytes, at most %d are read", fi.Size(), limit)
	}
	raw, err := io.ReadAll(io.LimitReader(l.f, limit+1))
	if err != nil {
		return err
	}
	for len(raw) > 0 {
		line, rest, whole := bytes.Cut(raw, []byte("\n"))
		raw = rest
		if !whole {
			// The write of this line broke off, or it is written now.
			l.tail = true
			return nil
		}
		if !bytes.HasSuffix(line, []byte(unfinished)) {
			each(string(line))
		}
	}
	return nil
}

// Add writes lines, each with its end, and makes sure that they are on the
// disk.
func (l *Lines) Add(lines string) error {
	if l.tail {
		lines = unfinished + "\n" + lines
	}
	if _, err := l.f.WriteString(lines); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.tail = false
	return nil
}

// Close closes the file.
func (l *Lines) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	f := l.f
	l.f = nil
	return f.Close()
}
