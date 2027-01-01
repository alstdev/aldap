package main

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/dirstate"
	"aldap/internal/store"
)

// notAccountBuckets are the buckets of the store without records of the
// accounts of a directory, each with the reason.
var notAccountBuckets = map[string]string{
	store.BucketAdmins:         "the selection of the administrators; every sync writes it whole",
	store.BucketSettings:       "settings of the store itself; the scheme of the keys is one of them",
	store.BucketWebCounters:    "short counters by the name typed and the address",
	store.BucketPrivacy:        "notices, breaches and marks; no account",
	store.BucketConsoleApps:    "applications of the admin panel",
	store.BucketChangeValues:   "by time; people by name",
	store.BucketReplica:        "copies of the directory; every sync writes them whole",
	store.BucketDirEntries:     "the own directory: its accounts keep their identifiers",
	store.BucketDirHistory:     "the own directory",
	store.BucketDirMeta:        "the own directory",
	store.BucketDirChain:       "links of the history of the own directory; no account",
	store.BucketDirValues:      "the own directory, by entryUUID",
	store.BucketSigninChain:    "links of the sign-in history; its notes keep the pairs of a move",
	store.BucketValuesChain:    "links of the log of values; no account",
	store.BucketDirValuesChain: "links of the log of values of the own directory",
	store.BucketPrivacyChain:   "links of the log of actions; its notes keep the pairs of a move, or the log could not be checked",
}

// storeBuckets reads the constants Bucket… of internal/store.
func storeBuckets(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("../../internal/store/*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, name := range files {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, id := range spec.Names {
				if !strings.HasPrefix(id.Name, "Bucket") || i >= len(spec.Values) {
					continue
				}
				if lit, ok := spec.Values[i].(*ast.BasicLit); ok {
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					out[id.Name] = v
				}
			}
			return true
		})
	}
	return out
}

// TestAccountBuckets_Complete: every bucket of the store either moves with
// the accounts to new keys or is on the list of those without their
// records, with the reason (SPEC §16.1).
func TestAccountBuckets_Complete(t *testing.T) {
	moved := map[string]bool{}
	for _, b := range accountBuckets {
		if moved[b.name] {
			t.Errorf("%s is listed twice", b.name)
		}
		moved[b.name] = true
	}
	all := storeBuckets(t)
	if len(all) != len(accountBuckets)+len(notAccountBuckets) {
		t.Errorf("%d buckets in the store, %d on the two lists", len(all), len(accountBuckets)+len(notAccountBuckets))
	}
	for id, name := range all {
		if moved[name] == (notAccountBuckets[name] != "") {
			t.Errorf("store.%s: does it hold records of accounts? Put it into accountBuckets or, with the reason, into notAccountBuckets", id)
		}
	}
}

// TestAccountBuckets_Move moves one record of every kind: it is under the
// new key, its value names the new key, and nothing names the former one.
func TestAccountBuckets_Move(t *testing.T) {
	k := newStoreKeys(t)
	st, err := store.Open(k.dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	h1, _ := store.ParseHalf(k.text1)
	h2, _ := store.ParseHalf(k.text2)
	if err := st.Unlock(h1, h2); err != nil {
		t.Fatal(err)
	}
	from, to := dirstate.AccountKey("", aliceDN), dirstate.IDKey("E-alice.adams")
	other := dirstate.AccountKey("", bobDN)
	names := func(field, key string) string { return `{"` + field + `":"` + key + `","kept":"yes"}` }
	type sample struct{ bucket, from, to, value, want string }
	var samples []sample
	for _, b := range []string{store.BucketPasswords, store.BucketTOTP, store.BucketConsolePasswords, store.BucketAppPasswords,
		store.BucketInactivity, store.BucketBrowsers, store.BucketSystems, store.BucketNoticeAcks, store.BucketActivity, store.BucketAccessLost, store.BucketLogins, store.BucketPlannedDeletion} {
		if b != store.BucketInactivity {
			samples = append(samples, sample{b, from, to, `{}`, `{}`})
		}
	}
	for _, p := range []string{"la/", "lp/app/", "lp/a/b/", "b/app/", "sa/", "sp/app/"} {
		samples = append(samples, sample{store.BucketInactivity, p + from, p + to, `{}`, `{}`})
	}
	samples = append(samples,
		sample{store.BucketTOTP, adminKeyPrefix + from, adminKeyPrefix + to, `{}`, `{}`},
		sample{store.BucketPrivacyLog, from + "\x002026-01-01", to + "\x002026-01-01", `{}`, `{}`},
		sample{store.BucketDataRequests, "r1", "r1", names("key", from), names("key", to)},
		sample{store.BucketDataCopies, "c1", "c1", names("key", from), names("key", to)},
		sample{store.BucketSigninHistory, "t1", "t1", signinRecord(from), signinRecord(to)},
		sample{store.BucketConsoleConfig, "seen/" + from, "seen/" + to, `{}`, `{}`},
	)
	raw, err := json.Marshal(dirstate.Block{Key: from, Account: "alice.adams", DN: aliceDN, Upstream: "ad"})
	if err != nil {
		t.Fatal(err)
	}
	put := func(bucket, key, value string) {
		t.Helper()
		if err := st.Put(bucket, key, []byte(value)); err != nil {
			t.Fatal(err)
		}
	}
	covered := map[string]bool{store.BucketBlocks: true, store.BucketLinks: true, store.BucketConsoleLinks: true, store.BucketTOTPLinks: true}
	for _, s := range samples {
		covered[s.bucket] = true
		put(s.bucket, s.from, s.value)
	}
	put(store.BucketBlocks, from, string(raw))
	for _, b := range []string{store.BucketLinks, store.BucketConsoleLinks, store.BucketTOTPLinks} {
		put(b, from, `{}`)
	}
	put(store.BucketConsoleConfig, "draft/"+from, `{"account":"`+from+`","name":"alice.adams","values":{"log.level":"\"info\""}}`)
	put(store.BucketConsoleConfig, "value/log.level", `{}`)
	put(store.BucketInactivity, "rl", `{}`)
	put(store.BucketPlannedDeletion, "~held", `{"keys":["`+from+`","`+other+`"],"token":"t"}`)
	put(store.BucketPasswords, other, `{}`)
	for _, b := range accountBuckets {
		if !covered[b.name] {
			t.Errorf("no sample of %s", b.name)
		}
	}

	blocks := dirstate.New(st, dirstate.Options{Logger: slog.New(slog.DiscardHandler)})
	if err := blocks.Load(); err != nil {
		t.Fatal(err)
	}
	m := newKeyMover(&vaultState{st: st, blocks: blocks})
	p, err := m.plan("ad", map[string]string{from: to}, nil, map[string]bool{other: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.left) != 0 {
		t.Errorf("left behind: %v", p.left)
	}
	if _, taken, err := st.MoveKeys(p.moves, nil); err != nil || len(taken) != 0 {
		t.Fatalf("move: %v, %d taken", err, len(taken))
	}
	for _, s := range samples {
		got, err := st.Get(s.bucket, s.to)
		if err != nil {
			t.Errorf("%s: %q did not move: %v", s.bucket, s.from, err)
			continue
		}
		var a, b any
		if json.Unmarshal(got, &a) != nil || json.Unmarshal([]byte(s.want), &b) != nil || !jsonEqual(a, b) {
			t.Errorf("%s: %q became %s, want %s", s.bucket, s.from, got, s.want)
		}
	}
	for _, name := range []string{"value/log.level", "draft/" + to} {
		if !hasKey(t, st, store.BucketConsoleConfig, name) {
			t.Errorf("console_config has no %q", name)
		}
	}
	if !hasKey(t, st, store.BucketInactivity, "rl") || !hasKey(t, st, store.BucketPasswords, other) {
		t.Error("a record of no account or of another one moved")
	}
	if err := blocks.Load(); err != nil {
		t.Fatal(err)
	}
	if b, ok := blocks.Find(to); !ok || b.Key != to || b.Account != "alice.adams" {
		t.Errorf("the block after the move: %+v, %v", b, ok)
	}
	// A link keeps the key its code was made with (vault.MovedLink); the
	// key of a block is the one of its record (dirstate.Blocks.Load).
	keeps := map[string]bool{store.BucketLinks: true, store.BucketConsoleLinks: true, store.BucketTOTPLinks: true, store.BucketBlocks: true}
	for _, b := range accountBuckets {
		err := st.ForEach(b.name, func(key string, value []byte) error {
			if strings.Contains(key, from) || !keeps[b.name] && strings.Contains(string(value), from) {
				t.Errorf("%s: %q still names the former key: %s", b.name, key, value)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
}

// signinRecord is a record of the sign-in history of an account.
func signinRecord(key string) string {
	return `{"schema":"1","ts":"2026-01-02T03:04:05Z","id":"i","seq":0,"event":"bind_ok","level":"low","host":"h","account":"alice","data":{"count":1},"account_key":"` + key + `"}`
}

func jsonEqual(a, b any) bool {
	x, errX := json.Marshal(a)
	y, errY := json.Marshal(b)
	return errX == nil && errY == nil && string(x) == string(y)
}
