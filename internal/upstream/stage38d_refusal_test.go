package upstream

import (
	"context"
	"errors"
	"testing"
)

// holdBind makes the fake server hold back its answer to the next bind of
// username: held reports that the answer is decided, release lets it go.
func holdBind(fs *fakeServer, username string) (held <-chan struct{}, release func()) {
	in, out := make(chan struct{}), make(chan struct{})
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.afterBind = func(name string) {
		if name != username {
			return
		}
		fs.mu.Lock()
		fs.afterBind = nil
		fs.mu.Unlock()
		close(in)
		<-out
	}
	return in, func() { close(out) }
}

func setPassword(fs *fakeServer, dn, pw string) {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	fs.passwords[dn] = pw
}

// TestServiceRefusal_LateSuccess (SPEC §32.4): a request that began before
// the directory refused the service account and succeeds after that does not
// make the server look up while the binds are stopped.
func TestServiceRefusal_LateSuccess(t *testing.T) {
	for _, tc := range []struct {
		name      string
		refuse    func(fs *fakeServer)
		suspended bool
	}{
		{"credentials", func(fs *fakeServer) { setPassword(fs, "cn=svc,dc=x", "rotated") }, true},
		{"other_cause", func(fs *fakeServer) {
			fs.mu.Lock()
			defer fs.mu.Unlock()
			fs.bindErr = adRefusal("530")
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, fss, ev := newFake(t, testConfig("ldap://a"), 2)
			ctx, s, fs := context.Background(), u.servers[0], fss[0]
			held, release := holdBind(fs, "cn=user,dc=x")
			done := make(chan error, 1)
			go func() { done <- u.UserBind(ctx, "cn=user,dc=x", "user-pw") }()
			<-held
			tc.refuse(fs)
			u.healthCheck(ctx, s)
			if st := u.Status()[0]; st.State != StateRefused || st.Suspended != tc.suspended {
				t.Fatalf("after the refusal: %+v", st)
			}
			release()
			if err := <-done; err != nil {
				t.Fatalf("the bind that began before the refusal: %v", err)
			}
			if st := u.Status()[0]; st.State != StateRefused || st.Suspended != tc.suspended || st.Cause == nil {
				t.Fatalf("a late success lifted the refusal: %+v", st)
			}
			if ev.count(EventUpstreamUp) != 0 {
				t.Fatalf("events = %v", ev.kinds())
			}
			if err := u.UserBind(ctx, "cn=user,dc=x", "user-pw"); !errors.Is(err, ErrServiceRefused) {
				t.Fatalf("the next bind: %v", err)
			}
		})
	}
}

// TestServiceRefusal_LateRefusal (SPEC §32.4): after "check again" the
// refusal of a bind that began before it does not stop the binds anew; the
// bind of the check decides.
func TestServiceRefusal_LateRefusal(t *testing.T) {
	u, fss, ev := newFake(t, testConfig("ldap://a"), 2)
	ctx, s, fs := context.Background(), u.servers[0], fss[0]
	setPassword(fs, "cn=svc,dc=x", "rotated")
	held, release := holdBind(fs, "cn=svc,dc=x")
	done := make(chan struct{})
	go func() { defer close(done); u.healthCheck(ctx, s) }()
	<-held
	u.healthCheck(ctx, s)
	if st := u.Status()[0]; st.State != StateRefused || !st.Suspended {
		t.Fatalf("after the refusal: %+v", st)
	}
	setPassword(fs, "cn=svc,dc=x", "svc-pw")
	u.Resume()
	u.healthCheck(ctx, s)
	release()
	<-done
	if st := u.Status()[0]; st.State != StateUp || st.Suspended || u.Refused() {
		t.Fatalf("a late refusal stopped the binds again: %+v", st)
	}
	if ev.count(EventServiceBindSuspended) != 1 {
		t.Fatalf("events = %v", ev.kinds())
	}
	// A refusal after the check counts as before.
	setPassword(fs, "cn=svc,dc=x", "rotated")
	u.healthCheck(ctx, s)
	if st := u.Status()[0]; st.State != StateRefused || !st.Suspended {
		t.Fatalf("a new refusal: %+v", st)
	}
}
