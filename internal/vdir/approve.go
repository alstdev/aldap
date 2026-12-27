package vdir

// This file: the confirmation of a sign-in by the person (second_factor =
// "approve" and "totp_or_approve", SPEC §36). A bind whose password was
// right asks the person and holds its answer until they decide. Everything
// else is checked before the person is asked, and the state of the account
// once more after: it may change while the bind waits.

import (
	"context"
	"slices"
	"time"

	"aldap/internal/approve"
	"aldap/internal/config"
	"aldap/internal/listener"
	"aldap/internal/ratelimit"
	"aldap/internal/upstream"
)

// ApprovalOptions serve the approvals of a profile.
type ApprovalOptions struct {
	Queue *approve.Queue
	// Channels returns where the person of an account may answer now: the
	// user page with 2FA connected, a trusted system that knows the person
	// (SPEC §36.1, §36.7). None: a sign-in without a code is refused.
	Channels func(key string) ([]string, error)
	// Timeout is how long a request waits.
	Timeout time.Duration
	// Ahead: people open sign-in beforehand (approve_mode = "ahead", SPEC
	// §36.5); nothing waits.
	Ahead bool
	// Connected tells when the 2FA of an account was connected: with
	// Ahead, sign-in opened with an earlier 2FA lets nobody in.
	Connected func(key string) (time.Time, error)
}

// What a successful bind says of its approval (bind_ok data.approval).
const (
	approvalGiven    = "given"
	approvalRepeated = "repeated"
	// approvalWindow: the person had opened sign-in beforehand.
	approvalWindow = "window"
)

// approveReasons are the bind_fail reasons of a sign-in that was not
// confirmed.
var approveReasons = map[approve.Decision]upstream.Reason{
	approve.Denied: upstream.ReasonApproveDenied, approve.NotMe: upstream.ReasonApproveDenied, approve.Timeout: upstream.ReasonApproveTimeout,
	approve.Busy: upstream.ReasonApproveBusy, approve.Paused: upstream.ReasonApprovePaused, approve.Canceled: upstream.ReasonApproveCanceled,
	approve.WindowClosed: upstream.ReasonApproveWindowClosed,
}

// asksSecond reports whether a password alone does not open the profile;
// asksPerson whether the person confirms sign-ins without a code.
func (d *Directory) asksSecond() bool { return config.HasSecondFactor(d.rules.SecondFactor) }
func (d *Directory) asksPerson() bool { return config.TakesApproval(d.rules.SecondFactor) }

// noSecond reports whether the account has no way to pass the second factor
// of the profile: no 2FA for a code, and nowhere to confirm a sign-in.
// coded: the string of the bind ends like a password with a code, so the
// code may decide.
func (d *Directory) noSecond(key string, enrolled, coded bool) (bool, error) {
	if !d.asksPerson() || d.o.Approvals == nil {
		return !enrolled, nil
	}
	if enrolled && coded && config.TakesCode(d.rules.SecondFactor) {
		return false, nil
	}
	by, err := d.o.Approvals.Channels(key)
	return len(by) == 0, err
}

// notEnrolled is the reason of an account that cannot pass the second
// factor of the profile (noSecond).
func (d *Directory) notEnrolled() upstream.Reason {
	if d.asksPerson() {
		return upstream.ReasonApproveNotEnrolled
	}
	return upstream.ReasonTOTPNotEnrolled
}

// approval asks the person of the account key about the bind b, whose
// password was right, and waits for the answer; nil when the sign-in may
// go on, else its refusal. While it waits the bind holds no reservation of
// the guard, no slot of its delays and no password: password is zeroed.
func (d *Directory) approval(ctx context.Context, b *bindCtx, password []byte, key, account string) *listener.Result {
	clear(password)
	a := d.o.Approvals
	if a == nil || a.Queue == nil {
		b.reason = upstream.ReasonStoreLocked
		res := unavailable()
		return &res
	}
	by, err := a.Channels(key)
	if err != nil {
		res := d.localError(b, err)
		return &res
	}
	if len(by) == 0 {
		b.reason = d.notEnrolled()
		return refusal()
	}
	ask := approve.Ask{Key: key, Account: account, Profile: d.rules.Name, IP: b.ip, Conn: b.conn.ID(), By: by, Timeout: a.Timeout}
	if a.Ahead {
		return d.enter(b, a, ask)
	}
	w, decision, err := a.Queue.Open(ask)
	if err != nil {
		b.reason = upstream.ReasonStoreError
		d.log.Error("approval not asked for", "conn_id", b.conn.ID(), "err", err)
		res := unavailable()
		return &res
	}
	b.approval = approvalRepeated
	if w != nil {
		b.approval = approvalGiven
		decision = d.hold(ctx, b, w)
	}
	if decision == approve.Approved {
		// A lock of the account or the address, or the lockdown, set
		// while the bind waited refuses it like a new one.
		if v, closed := d.o.Guard.Closed(b.ip, b.key); closed {
			if !b.released {
				d.o.Guard.Release(b.ip, b.key, b.pwHash)
			}
			b.approval, b.blocked = "", &v
			return refusal()
		}
		return d.localChecks(b)
	}
	b.approval, b.reason = "", approveReasons[decision]
	if decision == approve.NotMe {
		b.guardReason = ratelimit.ReasonNotMe
	}
	return refusal()
}

// enter lets a bind in while the person has sign-in open, and refuses it at
// once without. The state of the account was read just before, so it is not
// read again.
func (d *Directory) enter(b *bindCtx, a *ApprovalOptions, ask approve.Ask) *listener.Result {
	since, err := a.Connected(ask.Key)
	if err != nil {
		res := d.localError(b, err)
		return &res
	}
	decision, err := a.Queue.Enter(ask, since)
	if err != nil {
		b.reason = upstream.ReasonStoreError
		d.log.Error("approval not looked up", "conn_id", b.conn.ID(), "err", err)
		res := unavailable()
		return &res
	}
	if decision == approve.Approved {
		b.approval = approvalWindow
		return nil
	}
	b.reason = approveReasons[decision]
	return refusal()
}

// hold waits for the answer to w.
func (d *Directory) hold(ctx context.Context, b *bindCtx, w *approve.Waiting) approve.Decision {
	d.o.Guard.Release(b.ip, b.key, b.pwHash)
	b.released = true
	b.freeSlot()
	from := d.now()
	hctx, stop := b.conn.Hold(ctx)
	decision := w.Wait(hctx)
	stop()
	b.held = d.now().Sub(from)
	return decision
}

// personRefused reports a refusal that says nothing about a guess of a
// password: the password was right and nobody confirmed the sign-in, or the
// application gets no data and no password was looked at. The detectors do
// not see it, except «This is not me».
func (b *bindCtx) personRefused() bool {
	if b.reason == upstream.ReasonApproveDenied {
		return b.guardReason != ratelimit.ReasonNotMe
	}
	return slices.Contains([]upstream.Reason{upstream.ReasonApproveTimeout, upstream.ReasonApproveBusy, upstream.ReasonApprovePaused, upstream.ReasonApproveCanceled,
		upstream.ReasonApproveWindowClosed, upstream.ReasonRecipientClosed}, b.reason)
}
