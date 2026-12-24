package vault

// This file: a lock for each account. A password change computes several
// hashes and may wait for a slot before each of them; only the calls for
// the same account wait for it.

import "sync"

// accountLocks is a mutex per account key. The zero value is ready.
type accountLocks struct {
	mu   sync.Mutex
	held map[string]*accountLock
}

// accountLock is the lock of one account; users counts who holds it or
// waits for it, so that the last one removes it.
type accountLock struct {
	mu    sync.Mutex
	users int
}

// lock takes the lock of the account and returns the function that gives
// it back.
func (l *accountLocks) lock(key string) (unlock func()) {
	l.mu.Lock()
	if l.held == nil {
		l.held = map[string]*accountLock{}
	}
	a := l.held[key]
	if a == nil {
		a = &accountLock{}
		l.held[key] = a
	}
	a.users++
	l.mu.Unlock()
	a.mu.Lock()
	return func() { l.unlock(key, a) }
}

// tryLock is lock for a call that may be left out: ok is false when
// somebody holds the lock of the account.
func (l *accountLocks) tryLock(key string) (unlock func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held[key] != nil {
		return nil, false
	}
	if l.held == nil {
		l.held = map[string]*accountLock{}
	}
	a := &accountLock{users: 1}
	a.mu.Lock()
	l.held[key] = a
	return func() { l.unlock(key, a) }, true
}

func (l *accountLocks) unlock(key string, a *accountLock) {
	a.mu.Unlock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if a.users--; a.users == 0 {
		delete(l.held, key)
	}
}
