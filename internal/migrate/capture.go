package migrate

// This file: passwords kept at sign-in (SPEC §26.3). Until the end of the
// capture period a user moved from the server of [migration] without an
// own password is checked there with a bind of its entry; a password the
// server accepts becomes the own password, and from then on the server is
// not asked again. The password exists only in memory for the check.

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"aldap/internal/events"
	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
	"aldap/internal/vault"
)

// Where a kept password came from (password_captured data.via).
const (
	CaptureViaLDAP = "ldap"
	CaptureViaWeb  = "web"
)

// ErrNotInSource is returned when the server of [migration] has no user
// with the source identifier of the account, or more than one: the
// account has nothing to be checked against.
var ErrNotInSource = errors.New("migrate: the account is not on the server it was moved from")

// Binder checks a password on the server of [migration].
type Binder interface {
	Searcher
	UserBind(ctx context.Context, dn, password string) error
}

// PasswordKeeper keeps a password the server accepted (internal/vault).
type PasswordKeeper interface {
	CapturePassword(ctx context.Context, a vault.Account, password []byte) (bool, error)
}

// Capture keeps the passwords of moved users at sign-in.
type Capture struct {
	Server Binder
	Kind   string
	BaseDN string
	Users  *ldapfilter.Filter
	// Until returns the end of the capture period; the zero time is
	// none.
	Until func() time.Time
	// SourceOf returns the source identifier of the user with this
	// entryUUID, "" for a user that was not moved from a server.
	SourceOf func(id string) string
	Vault    PasswordKeeper
	Events   events.Sink
	Logger   *slog.Logger
	Now      func() time.Time
}

func (c *Capture) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Running reports whether the capture period runs.
func (c *Capture) Running() bool {
	if c == nil || c.Until == nil {
		return false
	}
	t := c.Until()
	return !t.IsZero() && c.now().Before(t)
}

// Applies reports whether a sign-in of the user with this entryUUID is
// checked on the server: the period runs and the user was moved from a
// server. It reads memory only.
func (c *Capture) Applies(id string) bool {
	return c.Running() && id != "" && c.SourceOf != nil && c.SourceOf(id) != ""
}

// CaptureRequests is how many requests Check makes to the server: the search
// for the user and the bind.
const CaptureRequests = 2

// Check checks password for the user with this entryUUID on the server
// and keeps it as the own password of a. via and profile name the
// sign-in for password_captured. A refusal of the server is its
// *upstream.BindError; a server that does not answer, upstream.ErrUnavailable;
// a user the server does not have, ErrNotInSource; an account that got a
// password meanwhile, vault.ErrHasPassword. It reports whether the kept
// password must be changed.
func (c *Capture) Check(ctx context.Context, id string, a vault.Account, password []byte, via, profile string) (bool, error) {
	if !c.Applies(id) {
		return false, ErrNotInSource
	}
	dn, err := c.find(ctx, c.SourceOf(id))
	if err != nil {
		return false, err
	}
	if err := c.Server.UserBind(ctx, dn, string(password)); err != nil {
		return false, err
	}
	must, err := c.Vault.CapturePassword(ctx, a, password)
	if err != nil {
		return false, err
	}
	if c.Events != nil {
		c.Events.Emit(events.Event{Event: events.PasswordCaptured, Level: events.LevelMedium, Account: a.Name, Profile: profile,
			Data: map[string]any{"via": via}})
	}
	return must, nil
}

// find returns the DN on the server of the user with the source
// identifier src: the entry moves there keep it. In AD the entry is read
// by its GUID (MS-ADTS 3.1.1.3.1.2.4: <GUID=…> names an object as a base
// DN), so no bytes of objectGUID go into a filter; elsewhere by entryUUID
// or nsUniqueId. Either way it must lie under the base DN and match the
// filter of users.
func (c *Capture) find(ctx context.Context, src string) (string, error) {
	base, err := ldapfilter.ParseDN(c.BaseDN)
	if err != nil {
		return "", fmt.Errorf("migrate: base DN: %w", err)
	}
	req := upstream.SearchRequest{Base: c.BaseDN, Scope: upstream.ScopeSub, Filter: c.Users, Attrs: []string{"1.1"}, SizeLimit: 2, OfBind: true}
	if c.Kind == "ad" {
		if !guidForm(src) {
			return "", ErrNotInSource
		}
		req.Base, req.Scope = "<GUID="+src+">", upstream.ScopeBase
	} else {
		if !printableID(src) {
			return "", ErrNotInSource
		}
		eq := func(attr string) *ldapfilter.Filter {
			return &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: attr, Value: src}
		}
		match := &ldapfilter.Filter{Kind: ldapfilter.Or, Children: []*ldapfilter.Filter{eq("entryUUID"), eq("nsUniqueId")}}
		req.Filter = match
		if c.Users != nil {
			req.Filter = &ldapfilter.Filter{Kind: ldapfilter.And, Children: []*ldapfilter.Filter{c.Users, match}}
		}
	}
	res, err := c.Server.Search(ctx, req)
	if err != nil {
		var le *ldap.Error
		if errors.As(err, &le) && le.ResultCode == ldap.LDAPResultNoSuchObject {
			return "", ErrNotInSource
		}
		return "", err
	}
	if len(res.Entries) != 1 || res.Entries[0].DN == "" {
		return "", ErrNotInSource
	}
	dn, err := ldapfilter.ParseDN(res.Entries[0].DN)
	if err != nil || !dn.IsUnder(base) {
		return "", ErrNotInSource
	}
	return res.Entries[0].DN, nil
}

// guidForm reports a UUID as guidString writes it.
func guidForm(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	h, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil && len(h) == 16
}
