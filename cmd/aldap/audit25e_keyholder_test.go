package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"aldap/internal/config"
	"aldap/internal/dirstate"
	"aldap/internal/events"
	"aldap/internal/keyholder"
	"aldap/internal/keyholder/khtest"
	"aldap/internal/secret"
	"aldap/internal/store"
)

// TestAudit25e_SlotKey_WipedAfterUse: the core wipes the slot key it hands
// to a Keyholder client once the client is done with it: after the check
// of the slot at start, after a request for the second half that is
// refused or released, and after the probe of aldap check --online
// (finding E-16).
func TestAudit25e_SlotKey_WipedAfterUse(t *testing.T) {
	k := newStoreKeys(t)
	srv := k.keyholder(t)
	var mu sync.Mutex
	var keys [][]byte
	prev := newKeyholder
	newKeyholder = func(c keyholder.Config) (*keyholder.Client, error) {
		mu.Lock()
		keys = append(keys, c.Key)
		mu.Unlock()
		return prev(c)
	}
	t.Cleanup(func() { newKeyholder = prev })
	cfg := config.Default()
	cfg.Store = config.Store{Dir: k.dir, Key: config.StoreKey{Half1File: k.half1, Keyholder: config.Keyholder{
		URL: srv.URL(), ID: "slot-01", KeyFile: k.khKey, Fingerprint: srv.FingerprintHex(), Timeout: config.Duration(2 * time.Second),
	}}}
	quiet := slog.New(slog.DiscardHandler)
	noEvents := events.SinkFunc(func(events.Event) {})
	locked := func(t *testing.T) *vaultState {
		t.Helper()
		st, err := store.Open(k.dir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = st.Close() })
		v := &vaultState{secrets: secret.Default, now: time.Now, st: st, log: quiet, ev: noEvents, cfg: cfg.Store}
		v.blocks, v.ended = dirstate.New(st, dirstate.Options{}), newEndedAccess(v, "")
		v.logins = dirstate.NewLogins(st, time.Now)
		return v
	}
	wiped := func(t *testing.T) {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(keys) == 0 {
			t.Fatal("no Keyholder client was built")
		}
		for i, key := range keys {
			if len(key) == 0 || !bytes.Equal(key, make([]byte, len(key))) {
				t.Errorf("slot key %d of %d is not wiped after use", i+1, len(keys))
			}
		}
		keys = nil
	}

	t.Run("start", func(t *testing.T) {
		v, err := openVault(cfg, quiet, noEvents, secret.Default)
		if err != nil {
			t.Fatal(err)
		}
		v.close()
		wiped(t)
	})
	t.Run("refused", func(t *testing.T) {
		srv.SetMode(khtest.Refuse)
		defer srv.SetMode(khtest.Release)
		if _, err := locked(t).fetchAndUnlock(context.Background()); err == nil {
			t.Fatal("a refusal unlocked the store")
		}
		wiped(t)
	})
	t.Run("released", func(t *testing.T) {
		v := locked(t)
		if _, err := v.fetchAndUnlock(context.Background()); err != nil || v.st.Locked() {
			t.Fatalf("release: %v", err)
		}
		wiped(t)
	})
	t.Run("check_online", func(t *testing.T) {
		var res checkResult
		checkKeyholder(context.Background(), cfg, &res)
		if len(res.Errors) != 0 || len(res.Online) != 1 || !res.Online[0].OK {
			t.Fatalf("check = %+v", res)
		}
		wiped(t)
	})
}

// TestAudit25e_UnlockCancelled_KeepsReason: an aldapctl store unlock that
// ends before the Keyholder answers (aldapctl stopped or timed out, the
// core shuts down) leaves the reason of the lock as it was and emits no
// store_locked: the exchange ends with the request, so nothing was
// learned about the Keyholder (follow-up of finding E-15).
func TestAudit25e_UnlockCancelled_KeepsReason(t *testing.T) {
	k := newStoreKeys(t)
	hold := make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-hold }))
	t.Cleanup(func() { close(hold); srv.Close() })
	fp := sha256.Sum256(srv.Certificate().Raw)
	cfg := config.Default()
	cfg.Store = config.Store{Dir: k.dir, Key: config.StoreKey{Half1File: k.half1, Keyholder: config.Keyholder{
		URL: srv.URL + "/k", ID: "slot-01", KeyFile: k.khKey, Fingerprint: hex.EncodeToString(fp[:]), Timeout: config.Duration(10 * time.Second),
	}}}
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var mu sync.Mutex
	var seen []events.Event
	sink := events.SinkFunc(func(e events.Event) { mu.Lock(); seen = append(seen, e); mu.Unlock() })
	v := &vaultState{secrets: secret.Default, now: time.Now, st: st, log: slog.New(slog.DiscardHandler), ev: sink, cfg: cfg.Store}
	v.blocks, v.ended = dirstate.New(st, dirstate.Options{}), newEndedAccess(v, "")
	v.logins = dirstate.NewLogins(st, time.Now)
	v.reason = reasonKeyholderPref + keyholder.CodeRefused
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	err = v.unlockNow(ctx)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) || !st.Locked() {
		t.Fatalf("unlock = %v, locked %v; want the context error and a locked store", err, st.Locked())
	}
	mu.Lock()
	defer mu.Unlock()
	if v.reason != reasonKeyholderPref+keyholder.CodeRefused || len(seen) != 0 {
		t.Fatalf("reason %q, events %v; want the reason kept and no event", v.reason, seen)
	}
}
