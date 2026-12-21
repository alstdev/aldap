package testdir

import "time"

// badPasswords is the lockout state of one account (WithLockout).
type badPasswords struct {
	count  int
	last   time.Time
	locked bool
}

// lockoutKey is the canonical DN of an entry.
func lockoutKey(e *Entry) string {
	dn, err := e.parsedDN()
	if err != nil {
		return e.DN
	}
	return dn.Canonical()
}

// badPassword counts a wrong password of an account that is not locked
// out yet and locks it out at the threshold.
func (s *Server) badPassword(e *Entry) {
	if s.opts.lockoutAt <= 0 {
		return
	}
	now := time.Now()
	s.badMu.Lock()
	defer s.badMu.Unlock()
	b := s.bad[lockoutKey(e)]
	if b == nil {
		b = &badPasswords{}
		s.bad[lockoutKey(e)] = b
	}
	if b.locked {
		return
	}
	if !b.last.IsZero() && now.Sub(b.last) > s.opts.lockoutWindow {
		b.count = 0
	}
	b.count++
	b.last = now
	if b.count >= s.opts.lockoutAt {
		b.locked = true
	}
}

// goodPassword clears the count of an account that is not locked out.
func (s *Server) goodPassword(e *Entry) {
	s.badMu.Lock()
	defer s.badMu.Unlock()
	if b := s.bad[lockoutKey(e)]; b != nil && !b.locked {
		b.count = 0
	}
}

// lockedOut reports an account locked out by wrong passwords.
func (s *Server) lockedOut(e *Entry) bool {
	s.badMu.Lock()
	defer s.badMu.Unlock()
	b := s.bad[lockoutKey(e)]
	return b != nil && b.locked
}

// BadPasswords returns the count of wrong passwords of the entry with the
// DN and whether it is locked out (WithLockout).
func (s *Server) BadPasswords(dn string) (count int, locked bool) {
	e := s.Dir.Lookup(dn)
	if e == nil {
		return 0, false
	}
	s.badMu.Lock()
	defer s.badMu.Unlock()
	if b := s.bad[lockoutKey(e)]; b != nil {
		return b.count, b.locked
	}
	return 0, false
}

// ResetLockout unlocks every account and clears the counts.
func (s *Server) ResetLockout() {
	s.badMu.Lock()
	defer s.badMu.Unlock()
	clear(s.bad)
}
