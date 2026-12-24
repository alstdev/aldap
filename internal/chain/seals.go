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
	"os"
	"strconv"
	"strings"
	"time"
)

// SealsFile is the name of the file in the directory of the seals.
const SealsFile = "aldap-privacy-log.seals"

// maxSeals bounds the size of the file that is read: more than a hundred
// years of lines.
const maxSeals = 4 << 20

// ErrSeals tells that the file of the seals cannot be used.
var ErrSeals = errors.New("the file of the seals cannot be used")

// Seals is the file of the seals, open for one more line.
type Seals struct {
	// Points are the seals of the file, the oldest first.
	Points []Point
	// Bad is the first line that is no seal; nil when all are.
	Bad *Mismatch

	lines *Lines
}

// ReadSeals reads the seals of dir; without the file there are none.
func ReadSeals(dir string) (*Seals, error) {
	s, err := openSeals(dir, false)
	if errors.Is(err, os.ErrNotExist) {
		return &Seals{}, nil
	}
	return s, err
}

// OpenSeals reads the seals of dir and keeps the file open for Add; the
// file is created when it is not there, the directory is not.
func OpenSeals(dir string) (*Seals, error) { return openSeals(dir, true) }

func openSeals(dir string, create bool) (*Seals, error) {
	s := &Seals{}
	last := ""
	lines, err := OpenLines(dir, SealsFile, maxSeals, create, func(line string) {
		p, ok := parseSeal(line)
		if !ok || p.Day <= last {
			if s.Bad == nil {
				s.Bad = &Mismatch{Reason: Damaged, Date: last}
			}
			return
		}
		last = p.Day
		s.Points = append(s.Points, p)
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrSeals, err)
	}
	s.lines = lines
	return s, nil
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
	if err := s.lines.Add(fmt.Sprintf("%s %d %x\n", p.Day, p.N, p.Hash)); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	s.Points = append(s.Points, p)
	return nil
}

// Close closes the file.
func (s *Seals) Close() error {
	if err := s.lines.Close(); err != nil {
		return fmt.Errorf("%w: %w", ErrSeals, err)
	}
	return nil
}
