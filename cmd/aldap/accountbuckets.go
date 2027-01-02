package main

// This file: which buckets of the store hold records of accounts, how their
// record keys are read, and the form of these keys (SPEC §50.5): a store with
// records of the people of a kind = "generic" directory under the keys of a
// former version does not open with such a directory.

import (
	"errors"
	"fmt"
	"strings"

	"aldap/internal/cfgstore"
	"aldap/internal/config"
	"aldap/internal/identity"
	"aldap/internal/inactivity"
	"aldap/internal/privacy"
	"aldap/internal/store"
)

// accountBucket is a bucket whose records belong to accounts.
type accountBucket struct {
	name string
	// account reads the account key out of the key of a record, "" for a
	// record of no account. Nil: the whole key.
	account func(key string) string
	// inValue: the records have keys of their own, and their values name the
	// accounts.
	inValue bool
}

// accountBuckets are the buckets with the records of accounts. A new bucket
// belongs here or, with the reason, on the list of
// TestAccountBuckets_Complete.
var accountBuckets = []accountBucket{
	{name: store.BucketPasswords},
	// A console 2FA and its link not yet moved to one 2FA per account
	// carry adminKeyPrefix.
	{name: store.BucketTOTP, account: adminKeyAccount},
	{name: store.BucketLinks, account: adminKeyAccount},
	{name: store.BucketConsoleLinks},
	{name: store.BucketTOTPLinks},
	{name: store.BucketConsolePasswords},
	{name: store.BucketAppPasswords},
	{name: store.BucketBlocks},
	{name: store.BucketInactivity, account: inactivityAccount},
	{name: store.BucketBrowsers},
	{name: store.BucketSystems},
	{name: store.BucketNoticeAcks},
	{name: store.BucketActivity},
	{name: store.BucketAccessLost},
	{name: store.BucketLogins},
	{name: store.BucketNameHeld},
	{name: store.BucketLinkOnly},
	{name: store.BucketPlannedDeletion},
	{name: store.BucketPrivacyLog, account: logAccount},
	{name: store.BucketDataRequests, inValue: true},
	{name: store.BucketDataCopies, inValue: true},
	{name: store.BucketConsoleConfig, account: draftAccount},
	{name: store.BucketSigninHistory, inValue: true},
}

func adminKeyAccount(key string) string { return strings.TrimPrefix(key, adminKeyPrefix) }

func inactivityAccount(key string) string {
	_, account := inactivity.SplitKey(key)
	return account
}

func logAccount(key string) string {
	account, _ := privacy.SplitLogKey(key)
	return account
}

func draftAccount(key string) string {
	_, account := cfgstore.SplitKey(key)
	return account
}

// keyFormMark is the mark of a store whose records of the people of a generic
// directory, if there are any, lie under their entryUUID. It is readable while
// the store is locked and can only make a store refused that lacks it.
const keyFormMark = "keyform/entryuuid"

// errFormerKeys refuses a store with records under the keys of a former
// version.
var errFormerKeys = errors.New("the store holds records of people of a directory of kind = \"generic\" under the keys of a former version, and they cannot be read: " +
	"who they belong to is not known for certain. Set up a new store (aldapctl store init) for a configuration with such a directory; without one this store opens as before")

// checkKeyForm checks the form of the record keys for a configuration (SPEC
// §50.5). Only the names of the records are read, so it works while the store
// is locked. The own directory of server.mode = standalone has had these keys
// from the start.
func checkKeyForm(st *store.Store, cfg *config.Config) error {
	if cfg.Server.Mode == "standalone" {
		return nil
	}
	if marks, err := st.Marks(keyFormMark); err != nil || len(marks) > 0 {
		return err
	}
	former, err := hasUUIDKeys(st)
	if err != nil {
		return err
	}
	if !former {
		return st.Mark(keyFormMark)
	}
	for _, name := range sortedKeys(cfg.Upstreams) {
		if u := cfg.Upstreams[name]; u != nil && identity.Of(u.Kind) == identity.UUID {
			return fmt.Errorf("upstream.%s: %w", name, errFormerKeys)
		}
	}
	return nil
}

// hasUUIDKeys reports whether a record lies under an account key of the
// length of identity.UUIDKey.
func hasUUIDKeys(st *store.Store) (bool, error) {
	for i := range accountBuckets {
		b := &accountBuckets[i]
		if b.inValue {
			continue // the values are not read: the names alone tell the form
		}
		keys, err := st.Keys(b.name)
		if err != nil {
			return false, err
		}
		for _, key := range keys {
			if b.account != nil {
				key = b.account(key)
			}
			if identity.IsUUIDKey(key) {
				return true, nil
			}
		}
	}
	return false, nil
}
