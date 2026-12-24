package chain

// This file: the file of the seals (SPEC §42.4). One line a day holds the
// day, the number and the hash of the last link. Lines are only added:
// nothing here takes one out or changes it.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// SealsFile is the name of the file in the directory of the seals.
const SealsFile = "aldap-privacy-log.seals"

// maxSeals bounds the size of the file that is read: more than a hundred
// years of lines.
const maxSeals = 4 << 20

// unfinished ends a line whose write broke off: the next line stands after
// it, and the broken one is not a seal.
const unfinished = " !"

// ErrSeals tells that the file of the seals cannot be used.
var ErrSeals = errors.New("the file of the seals cannot be used")

// Seals is the file of the seals, open for one more line.
type Seals struct {
	// Points are the seals of the file, the oldest first.
	Points []Point
	// Bad is the first line that is no seal; nil when all are.
	Bad *Mismatch

	f *os.File
	// tail tells that the last line has no end.
	tail bool
}

// ReadSeals reads the seals of dir; without the file there are none.
func ReadSeals(dir string) (*Seals, error) {
	s, err := openSeals(dir, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		// The directory has to be there: a volume that is not mounted is
		// not an empty one.
		if fi, statErr := os.Stat(dir); statErr != nil {
			return nil, fmt.Errorf("%w: %w", ErrSeals, statErr)
		} else if !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s is not a directory", ErrSeals, dir)
		}
		return &Seals{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeals, err)
	}
	return s, s.Close()
}

// OpenSeals reads the seals of dir and keeps the file open for Add; the
// file is created when it is not there, the directory is not.
func OpenSeals(dir string) (*Seals, error) {
	s, err := openSeals(dir, os.O_RDWR|os.O_APPEND|os.O_CREATE)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeals, err)
	}
	return s, nil
}

func openSeals(dir string, flag int) (*Seals, error) {
	path := filepath.Join(dir, SealsFile)
	before, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist) && flag&os.O_CREATE != 0:
		flag |= os.O_EXCL
	case err != nil:
		return nil, err
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.OpenFile(path, flag, 0o600)
	if err != nil {
		return nil, err
	}
	s := &Seals{f: f}
	if err := s.read(before); err != nil {
		_ = f.Close() //nolint:errcheck // the first error is the one to report
		return nil, err
	}
	if before == nil {
		if d, err := os.Open(dir); err == nil {
			_ = d.Sync()  //nolint:errcheck // not supported everywhere
			_ = d.Close() //nolint:errcheck // read only
		}
	}
	return s, nil
}

// read reads the lines; before is the file as it was found.
func (s *Seals) read(before os.FileInfo) error {
	fi, err := s.f.Stat()
	if err != nil {
		return err
	}
	if before != nil && !os.SameFile(before, fi) {
		return errors.New("the file was replaced while it was opened")
	}
	if fi.Size() > maxSeals {
		return fmt.Errorf("the file has %d bytes, at most %d are read", fi.Size(), maxSeals)
	}
	raw, err := io.ReadAll(io.LimitReader(s.f, maxSeals+1))
	if err != nil {
		return err
	}
	last := ""
	for len(raw) > 0 {
		line, rest, whole := bytes.Cut(raw, []byte("\n"))
		raw = rest
		if !whole {
			// The write of this line broke off, or it is written now.
			s.tail = true
			return nil
		}
		if bytes.HasSuffix(line, []byte(unfinished)) {
			continue
		}
		p, ok := parseSeal(string(line))
		if !ok || p.Day <= last {
			if s.Bad == nil {
				s.Bad = &Mismatch{Reason: Damaged, Date: last}
			}
			continue
		}
		last = p.Day
		s.Points = append(s.Points, p)
	}
	return nil
}

// parseSeal reads a line of the file.
func parseSeal(line string) (Point, bool) {
	part := strings.Split(line, " ")
	if len(part) != 3 {
		return Point{}, false
	}
	if _, err := time.Parse(time.DateOnly, part[0]); err != nil {
		return Point{}, false
	}
	n, err := strconv.ParseUint(part[1], 10, 64)
	if err != nil {
		return Point{}, false
	}
	hash, err := hex.DecodeString(part[2])
	if err != nil || len(hash) != sha256.Size || n == 0 {
		return Point{}, false
	}
	return Point{Day: part[0], Head: Head{N: n, Hash: hash}}, true
}

// Last is the newest seal; false without any.
func (s *Seals) Last() (Point, bool) {
	if len(s.Points) == 0 {
		return Point{}, false
	}
	return s.Points[len(s.Points)-1], true
}

// Has reports whether p is one of the seals.
func (s *Seals) Has(p Point) bool {
	for _, q := range s.Points {
		if q.Day == p.Day {
			return q.N == p.N && bytes.Equal(q.Hash, p.Hash)
		}
	}
	return false
}

// Add writes one more seal and makes sure that it is on the disk.
func (s *Seals) Add(p Point) error {
	line := fmt.Sprintf("%s %d %x\n", p.Day, p.N, p.Hash)
	if s.tail {
		line = unfinished + "\n" + line
	}
	if _, err := s.f.WriteString(line); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	if err := s.f.Sync(); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	s.tail = false
	s.Points = append(s.Points, p)
	return nil
}

// Close closes the file.
func (s *Seals) Close() error {
	if s.f == nil {
		return nil
	}
	f := s.f
	s.f = nil
	if err := f.Close(); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	return nil
}
