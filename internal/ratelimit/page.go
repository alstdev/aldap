package ratelimit

import (
	"slices"

	"aldap/internal/config"
)

// UserPage returns the policy the user page and the console check and count
// wrong passwords with: only the counters of all applications and of the
// directory (SPEC §38.1). The pages keep their own counters for themselves
// (SPEC §20.2); cfg is the global [ratelimit].
func (l *Limiter) UserPage(cfg config.Ratelimit) (*Policy, error) {
	return l.Policy("", cfg)
}

// PageLocked reports a lock of the account that closes the pages: one of
// all applications or, for a password the directory is to check, the one of
// the directory. It only looks: a sign-in goes through PageTry.
func (p *Policy) PageLocked(account string, directory bool) (LockInfo, bool) {
	acct := p.pageKey(account)
	if acct == "" {
		return LockInfo{}, false
	}
	now := p.l.now()
	scopes := []string{ScopeAll}
	if directory {
		scopes = append(scopes, ScopeDirectory)
	}
	for _, sc := range scopes {
		if e, ok := p.l.lockedEntry(p.l.acctLocks, TargetAccount, scopeKey(sc, "", acct), now); ok {
			return e.info(TargetAccount), true
		}
	}
	return LockInfo{}, false
}

// PageAttempt is one password typed on a page, on its way to a check. It
// holds a place in the counters of its account until its outcome is
// counted, as the bind of an application does (PreBind): passwords typed at
// once, on the pages and in the applications together, cannot go past a
// budget. It is not safe for concurrent use.
type PageAttempt struct {
	p *Policy
	// acct is the account key, "" when nothing is counted for it.
	acct string
	// scopes are the counters it holds a place in.
	scopes []string
}

// PageTry admits one check of a password typed on a page: not while the
// account is locked everywhere or, for a password the directory is to
// check, in the directory, nor while the failures counted and the attempts
// in flight reach a budget. An admitted attempt ends with Done; a wrong
// password is counted with Failed before.
func (p *Policy) PageTry(account string, directory bool) (*PageAttempt, bool) {
	a := &PageAttempt{p: p, acct: p.pageKey(account)}
	if !a.take(ScopeAll) || directory && !a.take(ScopeDirectory) {
		a.Done()
		return a, false
	}
	return a, true
}

// pageKey is the key an account is counted under on a page, "" for one
// that is not counted.
func (p *Policy) pageKey(account string) string {
	acct := normAccount(account)
	if !p.cfg.Enabled || p.allowAccts[acct] {
		return ""
	}
	return acct
}

// take reserves a place in the counter of a scope.
func (a *PageAttempt) take(scope string) bool {
	if a.acct == "" || slices.Contains(a.scopes, scope) {
		return true
	}
	p, l, now, id := a.p, a.p.l, a.p.l.now(), scopeKey(scope, "", a.acct)
	if _, locked := l.lockedEntry(l.acctLocks, TargetAccount, id, now); locked {
		return false
	}
	lim := p.limit(scope)
	l.mu.Lock()
	defer l.mu.Unlock()
	if active(l.acctLocks, id, now) {
		return false
	}
	w := l.acctFails[id]
	if w != nil {
		w.prune(now, lim.window)
	}
	if lim.max > 0 && w.count(scope)+l.pendingCount("a:"+id, now) >= p.accountBudget(scope, a.acct, now) {
		return false
	}
	if !l.addPending([]string{"a:" + id}, now) {
		l.log.Warn("ratelimit: in-flight table full, sign-in on a page refused")
		return false
	}
	a.scopes = append(a.scopes, scope)
	return true
}

// Resolve moves the attempt to the account the typed name turned out to
// be; false when that account is locked or its budget is taken.
func (a *PageAttempt) Resolve(account string) bool {
	key := a.p.pageKey(account)
	if key == a.acct {
		return true
	}
	a.Done()
	a.acct = key
	return a.take(ScopeAll)
}

// Directory asks for a place in the directory counter as well, before the
// password goes to the directory; false: it must not go there.
func (a *PageAttempt) Directory() bool { return a.take(ScopeDirectory) }

// Failed counts a wrong password towards account_total and, when the
// directory checked it, account_directory, locks the account when a budget
// is reached and ends the attempt.
func (a *PageAttempt) Failed(directory bool) {
	if directory {
		a.count(ScopeAll, ScopeDirectory)
	} else {
		a.count(ScopeAll)
	}
}

// NoAnswer counts a password the directory did not answer towards
// account_directory only (ReasonNoAnswer) and ends the attempt.
func (a *PageAttempt) NoAnswer() { a.count(ScopeDirectory) }

func (a *PageAttempt) count(scopes ...string) {
	defer a.Done()
	p, l, acct := a.p, a.p.l, a.acct
	if acct == "" {
		return
	}
	now := l.now()
	counts, budgets := map[string]int{}, map[string]int{}
	l.mu.Lock()
	l.roomFor(scopes, "", acct)
	for _, sc := range scopes {
		budgets[sc] = p.accountBudget(sc, acct, now)
		counts[sc] = addFailure(l.acctFails, scopeKey(sc, "", acct), sc, now, p.limit(sc).window, l.o.MaxEntries)
	}
	l.mu.Unlock()
	for _, sc := range scopes {
		if p.limit(sc).max > 0 && counts[sc] >= budgets[sc] {
			l.lock(lockReq{target: TargetAccount, scope: sc, key: acct, until: now.Add(p.accountLockDuration(sc, acct, now)), source: SourceRatelimit, failures: counts[sc]})
		}
	}
}

// Done ends the attempt; safe to call more than once.
func (a *PageAttempt) Done() {
	l := a.p.l
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, sc := range a.scopes {
		l.dropPending("a:" + scopeKey(sc, "", a.acct))
	}
	a.scopes = nil
}
