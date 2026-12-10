package main

import (
	"bytes"
	"context"
	"log/slog"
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
		v.blocks = dirstate.New(st, dirstate.Options{})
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
