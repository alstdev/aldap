package dirstate

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	ldap "github.com/go-ldap/ldap/v3"

	"aldap/internal/ldapfilter"
	"aldap/internal/store"
	"aldap/internal/upstream"
)

// States of an account found by a point lookup in the directory (SPEC
// §32.3).
const (
	// StateActive: the account is in the directory, enabled, its end not
	// passed: it left the selection (a group, a filter of the profile).
	StateActive = "active"
	// StateDisabled: the directory marks the account as disabled.
	StateDisabled = "disabled"
	// StateExpired: the end of the account has passed.
	StateExpired = "expired"
	// StateGone: the directory has no such account.
	StateGone = "gone"
)

// State looks up one known account in the directory by its key and
// tells its state: by objectGUID in Active Directory (the base
// <GUID=…>, MS-ADTS 3.1.1.3.1.2.4, so no bytes of it go into a filter),
// by id_attribute or else by the DN in a generic one. It reads only the
// service attributes; an entry outside base_dn, or a lookup that finds
// several entries, reads as gone. It returns the account as the
// directory has it now (the zero Account when gone).
func (s AdminSource) State(ctx context.Context, a Account) (Account, string, error) {
	var req upstream.SearchRequest
	switch {
	case s.Kind == "ad" && len(a.GUID) == 16:
		req = upstream.SearchRequest{Base: "<GUID=" + GUIDString([]byte(a.GUID)) + ">", Scope: upstream.ScopeBase, Filter: ldapfilter.True()}
	case a.ID != "" && s.Keys.Attr != "":
		req = upstream.SearchRequest{Base: s.BaseDN, Scope: upstream.ScopeSub,
			Filter: &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: s.Keys.Attr, Value: a.ID}}
	case a.DN != "":
		req = upstream.SearchRequest{Base: a.DN, Scope: upstream.ScopeBase, Filter: ldapfilter.True()}
	default:
		return Account{}, StateGone, nil
	}
	req.Attrs, req.SizeLimit = s.attrs(), 2
	r, err := s.Up.Search(ctx, req)
	if err != nil {
		if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
			return Account{}, StateGone, nil
		}
		return Account{}, "", fmt.Errorf("state of an account: %w", err)
	}
	if len(r.Entries) != 1 || r.Truncated {
		return Account{}, StateGone, nil
	}
	e := r.Entries[0]
	if !s.underBase(e.DN) {
		return Account{}, StateGone, nil
	}
	acct := s.account(e)
	if s.Kind != "ad" {
		off, err := s.disabled(ctx, e.DN)
		if err != nil {
			return Account{}, "", err
		}
		if off {
			return acct, StateDisabled, nil
		}
	}
	switch acct.Refusal(s.now(), false) {
	case ReasonDisabled:
		return acct, StateDisabled, nil
	case ReasonExpired:
		return acct, StateExpired, nil
	}
	return acct, StateActive, nil
}

// underBase reports whether dn lies under base_dn ("" = any).
func (s AdminSource) underBase(dn string) bool {
	if s.BaseDN == "" {
		return true
	}
	base, err := ldapfilter.ParseDN(s.BaseDN)
	if err != nil {
		return false
	}
	d, err := ldapfilter.ParseDN(dn)
	return err == nil && (d.Equal(base) || d.IsUnder(base))
}

// GUIDString writes an objectGUID of Active Directory as a UUID: the
// first three parts are stored little-endian.
func GUIDString(b []byte) string {
	o := []byte{b[3], b[2], b[1], b[0], b[5], b[4], b[7], b[6], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]}
	h := hex.EncodeToString(o)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// LostAccount is an account that left the copies or the selection of
// administrators with traces of activity (SPEC §32.3): it does not
// vanish; its state is looked up in the directory by its key, and its
// data follow the terms of SPEC §27.5.
type LostAccount struct {
	// Account is the account as the last copy or selection had it.
	Account Account `json:"account"`
	// Upstream names the directory to look it up in.
	Upstream string `json:"upstream"`
	// Role is the role in the console it lost ("" = it had none).
	Role string `json:"role,omitempty"`
	// Group is the role group it left (the DN; "" = none).
	Group string `json:"group,omitempty"`
	// Apps reports that it left every copy of the directory: the
	// applications lost it; Profiles names the profiles it was in.
	Apps     bool     `json:"apps,omitempty"`
	Profiles []string `json:"profiles,omitempty"`
	// Since is when it left.
	Since time.Time `json:"since"`
	// State is the last state the directory told (State*; "" = not
	// looked up yet), Checked when.
	State   string    `json:"state,omitempty"`
	Checked time.Time `json:"checked,omitzero"`
}

// LostStore is the part of the store the lost accounts use.
type LostStore interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// SaveLost writes the record of a lost account under its key.
func SaveLost(st LostStore, key string, l LostAccount) error {
	b, err := json.Marshal(l)
	if err != nil {
		return fmt.Errorf("lost account: %w", err)
	}
	if err := st.Put(store.BucketAccessLost, key, b); err != nil {
		return fmt.Errorf("lost account: %w", err)
	}
	return nil
}

// LoadLost reads the record of one lost account; ok is false without one.
func LoadLost(st LostStore, key string) (LostAccount, bool, error) {
	b, err := st.Get(store.BucketAccessLost, key)
	if errors.Is(err, store.ErrNotFound) || (err == nil && b == nil) {
		return LostAccount{}, false, nil
	}
	if err != nil {
		return LostAccount{}, false, fmt.Errorf("lost account: %w", err)
	}
	var l LostAccount
	if err := json.Unmarshal(b, &l); err != nil {
		return LostAccount{}, false, fmt.Errorf("lost account: %w", err)
	}
	return l, true, nil
}

// LostKeyed is a lost account with its key.
type LostKeyed struct {
	Key string
	LostAccount
}

// ListLost reads every lost account, the latest first.
func ListLost(st LostStore) ([]LostKeyed, error) {
	var out []LostKeyed
	err := st.ForEach(store.BucketAccessLost, func(k string, v []byte) error {
		var l LostAccount
		if err := json.Unmarshal(v, &l); err != nil {
			return err
		}
		out = append(out, LostKeyed{Key: k, LostAccount: l})
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("lost accounts: %w", err)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.After(out[j].Since)
		}
		return out[i].Key < out[j].Key
	})
	return out, nil
}

// DeleteLost deletes the record of a lost account (it is back, or its
// data are deleted).
func DeleteLost(st LostStore, key string) error {
	if err := st.Delete(store.BucketAccessLost, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("lost account: %w", err)
	}
	return nil
}
