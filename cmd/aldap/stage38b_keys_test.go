package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"aldap/internal/identity"
	"aldap/internal/store"
)

// notAccountBuckets are the buckets of the store without records of the
// accounts of a directory, each with the reason.
var notAccountBuckets = map[string]string{
	store.BucketAdmins:         "the selection of the administrators; every sync writes it whole",
	store.BucketSettings:       "settings of the store itself",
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
	store.BucketSigninChain:    "links of the sign-in history; its notes may keep the pairs of a move of a former version",
	store.BucketValuesChain:    "links of the log of values; no account",
	store.BucketDirValuesChain: "links of the log of values of the own directory",
	store.BucketPrivacyChain:   "links of the log of actions; its notes may keep the pairs of a move of a former version, or the log could not be checked",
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

// TestAccountBuckets_Complete: every bucket of the store either holds
// records of accounts or is on the list of those without them, with the
// reason (SPEC §50.4).
func TestAccountBuckets_Complete(t *testing.T) {
	listed := map[string]bool{}
	for _, b := range accountBuckets {
		if listed[b.name] {
			t.Errorf("%s is listed twice", b.name)
		}
		listed[b.name] = true
	}
	all := storeBuckets(t)
	if len(all) != len(accountBuckets)+len(notAccountBuckets) {
		t.Errorf("%d buckets in the store, %d on the two lists", len(all), len(accountBuckets)+len(notAccountBuckets))
	}
	for id, name := range all {
		if listed[name] == (notAccountBuckets[name] != "") {
			t.Errorf("store.%s: does it hold records of accounts? Put it into accountBuckets or, with the reason, into notAccountBuckets", id)
		}
	}
}

// TestAccountBuckets_Keys: of every bucket the key of the account is read out
// of the key of a record as the store has it, so a store with the keys of a
// former version is told by any of them (SPEC §50.5).
func TestAccountBuckets_Keys(t *testing.T) {
	key := identity.UUIDKey("6f1c1f0e-0000-4000-8000-0000000000b0")
	guid := identity.GUIDKey("0123456789abcdef")
	form := map[string][]string{
		store.BucketTOTP:          {"%s", adminKeyPrefix + "%s"},
		store.BucketLinks:         {"%s", adminKeyPrefix + "%s"},
		store.BucketInactivity:    {"la/%s", "lp/wiki/a/b/%s", "b/wiki/%s"},
		store.BucketPrivacyLog:    {"%s\x000000000000000001"},
		store.BucketConsoleConfig: {"draft/%s", "seen/%s"},
	}
	for _, b := range accountBuckets {
		if b.inValue {
			continue
		}
		forms := form[b.name]
		if forms == nil {
			forms = []string{"%s"}
		}
		for _, f := range forms {
			st := openStoreOf(t, newStoreKeys(t), true)
			if err := st.Put(b.name, fmt.Sprintf(f, guid), []byte("{}")); err != nil {
				t.Fatal(err)
			}
			if former, err := hasUUIDKeys(st); err != nil || former {
				t.Errorf("%s, %s of Active Directory: %v, %v", b.name, f, former, err)
			}
			if err := st.Put(b.name, fmt.Sprintf(f, key), []byte("{}")); err != nil {
				t.Fatal(err)
			}
			if former, err := hasUUIDKeys(st); err != nil || !former {
				t.Errorf("%s, %s: not found, %v", b.name, f, err)
			}
		}
	}
}
