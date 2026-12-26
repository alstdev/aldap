package migrate

// This file: the directory server of [migration] (SPEC §26.2). It is only
// read: units, users and groups under its base DN, with their stable
// identifiers, so that a second import changes the same entries.

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"aldap/internal/ldapfilter"
	"aldap/internal/upstream"
)

// FormatLDAP is an import from the server of [migration].
const FormatLDAP = "ldap"

// Errors of an import from the server.
var (
	// ErrNoSource: [migration] names no server.
	ErrNoSource = errors.New("migrate: no server to import from: set [migration] url")
	// ErrSource: the server did not answer, refused the reader or cut
	// the result.
	ErrSource = errors.New("migrate: the server to import from")
	// ErrSourceOptions: an import from the server takes its unit and base
	// from [migration] and no file.
	ErrSourceOptions = errors.New("migrate: an import from the server takes no file, unit or base DN: they come from [migration]")
)

// Searcher reads the server an import comes from (internal/upstream).
type Searcher interface {
	Search(ctx context.Context, req upstream.SearchRequest) (*upstream.Result, error)
}

// Source is the server of [migration].
type Source struct {
	Server Searcher
	// URL names the server in the confirmation of a check.
	URL    string
	Kind   string
	BaseDN string
	// Users and Groups select the entries that are moved.
	Users, Groups *ldapfilter.Filter
	// KeepTree repeats the units under BaseDN; else TargetUnit returns
	// the entryUUID of the unit every user and group goes into.
	KeepTree   bool
	TargetUnit func() (string, error)
	// Map moves an attribute of the server into a field: source name →
	// field name.
	Map map[string]string
}

// sourceAttrs are the attributes read: all user attributes, and by name
// those a server may keep as operational, which it leaves out of «*» (RFC
// 4511 §4.5.1.8): the stable identifiers and the state of an account.
var sourceAttrs = []string{"*", "entryUUID", "nsUniqueId", "nsAccountLock", "pwdAccountLockedTime", "pwdEndTime", "krbPrincipalExpiration"}

// lockAttrs say whether an account is disabled. [migration.map] copies
// them and leaves them in their place: the state is never lost.
var lockAttrs = []string{"nsaccountlock", "pwdaccountlockedtime", "useraccountcontrol"}

// attrs returns the attributes read: sourceAttrs and, as they can be
// operational too, those of Map.
func (s *Source) attrs() []string {
	out := slices.Clone(sourceAttrs)
	for _, n := range slices.Sorted(maps.Keys(s.Map)) {
		if !slices.ContainsFunc(out, func(a string) bool { return strings.EqualFold(a, n) }) {
			out = append(out, n)
		}
	}
	return out
}

// maxRanged bounds the requests for the values of one attribute of AD
// that come in ranges (member;range=…).
const maxRanged = 1000

// Read returns the entries to move: the units (with KeepTree), then the
// users and the groups. A failure of the server is ErrSource.
func (s *Source) Read(ctx context.Context) ([]*Record, error) {
	left := int64(maxRead)
	attrs := s.attrs()
	units := &ldapfilter.Filter{Kind: ldapfilter.Equality, Attr: "objectClass", Value: "organizationalUnit"}
	var out []*Record
	seen := map[string]bool{}
	for _, f := range []*ldapfilter.Filter{units, s.Users, s.Groups} {
		if f == units && !s.KeepTree {
			continue
		}
		res, err := s.Server.Search(ctx, upstream.SearchRequest{Base: s.BaseDN, Scope: upstream.ScopeSub, Filter: f, Attrs: attrs, SizeLimit: maxRecords + 1, MaxBytes: left, NameOnly: binaryNames})
		switch {
		case errors.Is(err, upstream.ErrTooLarge):
			return nil, tooLarge(s.BaseDN)
		case err != nil:
			return nil, fmt.Errorf("%w: %w", ErrSource, err)
		case len(res.Entries) > maxRecords:
			return nil, fmt.Errorf("%w: more than %d entries under %s: narrow base_dn or the filters", ErrSource, maxRecords, s.BaseDN)
		case res.Truncated:
			return nil, fmt.Errorf("%w: the server cut the result at %d entries: raise its size limit or narrow base_dn", ErrSource, len(res.Entries))
		}
		for _, e := range res.Entries {
			key := strings.ToLower(e.DN)
			if seen[key] {
				continue // a filter that matches a unit, a user or a group twice
			}
			seen[key] = true
			r, err := s.record(ctx, e, left)
			if err != nil {
				return nil, err
			}
			if left -= r.size(); left <= 0 {
				return nil, tooLarge(s.BaseDN)
			}
			out = append(out, r)
			if len(out) > maxRecords {
				return nil, fmt.Errorf("%w: more than %d entries under %s: narrow base_dn or the filters", ErrSource, maxRecords, s.BaseDN)
			}
		}
	}
	return out, nil
}

// tooLarge refuses a server that sends more than maxRead bytes.
func tooLarge(base string) error {
	return fmt.Errorf("%w: more than %d MiB under %s: narrow base_dn or the filters", ErrSource, maxRead>>20, base)
}

// record turns an entry of the server into a record: the values that
// came in ranges are read whole, left bytes at most, then the attributes of
// Map are renamed.
func (s *Source) record(ctx context.Context, e upstream.Entry, left int64) (*Record, error) {
	r := newRecord(0, e.DN)
	names := make([]string, 0, len(e.Attrs))
	for n := range e.Attrs {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		vals := e.Attrs[n]
		if base, _, hi, ok := ranged(n); ok {
			more, err := s.ranges(ctx, e.DN, base, hi, len(vals), left)
			if err != nil {
				return nil, err
			}
			vals = append(slices.Clone(vals), more...)
			n = base
		}
		for _, v := range vals {
			if err := r.add(n, v); err != nil {
				return nil, fmt.Errorf("%w: %s: %w", ErrSource, e.DN, err)
			}
		}
	}
	for from, to := range s.Map {
		r.rename(from, to)
	}
	return r, nil
}

// ranged parses «member;range=0-1499»: the values of a large attribute of
// AD come in parts. hi is -1 for the last part («*»).
func ranged(name string) (base string, lo, hi int, ok bool) {
	base, opt, found := strings.Cut(name, ";range=")
	if !found {
		return "", 0, 0, false
	}
	a, b, found := strings.Cut(opt, "-")
	if !found {
		return "", 0, 0, false
	}
	lo, err := strconv.Atoi(a)
	if err != nil || lo < 0 {
		return "", 0, 0, false
	}
	if b == "*" {
		return base, lo, -1, true
	}
	hi, err = strconv.Atoi(b)
	if err != nil || hi < lo {
		return "", 0, 0, false
	}
	return base, lo, hi, true
}

// ranges reads the parts of attr after the one ending at hi (MS-ADTS
// 3.1.1.3.1.3.3), left bytes at most.
func (s *Source) ranges(ctx context.Context, dn, attr string, hi, got int, left int64) ([]string, error) {
	var out []string
	for i := 0; hi >= 0; i++ {
		if i >= maxRanged || got+len(out) > maxValues {
			return nil, fmt.Errorf("%w: %s: more than %d values of %s", ErrSource, dn, maxValues, attr)
		}
		want := fmt.Sprintf("%s;range=%d-*", attr, hi+1)
		res, err := s.Server.Search(ctx, upstream.SearchRequest{Base: dn, Scope: upstream.ScopeBase, Attrs: []string{want}, MaxBytes: left})
		if errors.Is(err, upstream.ErrTooLarge) {
			return nil, tooLarge(s.BaseDN)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSource, err)
		}
		if len(res.Entries) != 1 {
			return nil, fmt.Errorf("%w: %s: the values of %s are gone", ErrSource, dn, attr)
		}
		part := false
		for n, vals := range res.Entries[0].Attrs {
			base, lo, next, ok := ranged(n)
			if !ok || !strings.EqualFold(base, attr) || lo != hi+1 {
				continue
			}
			out = append(out, vals...)
			hi, part = next, true
			for _, v := range vals {
				left -= int64(len(v))
			}
		}
		if left <= 0 {
			return nil, tooLarge(s.BaseDN)
		}
		if !part {
			return nil, fmt.Errorf("%w: %s: the server sent no next part of %s", ErrSource, dn, attr)
		}
	}
	return out, nil
}

// mark is what a confirmation of a check of the server confirms in place
// of a file: the server and what is read from it.
func (s *Source) mark() []byte {
	parts := make([]string, 0, 6+len(s.Map))
	parts = append(parts, FormatLDAP, s.URL, s.BaseDN, filterString(s.Users), filterString(s.Groups), strconv.FormatBool(s.KeepTree))
	keys := make([]string, 0, len(s.Map))
	for k := range s.Map {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+s.Map[k])
	}
	return []byte(strings.Join(parts, "\x00"))
}

func filterString(f *ldapfilter.Filter) string {
	s, err := upstream.SerializeFilter(f)
	if err != nil {
		return ""
	}
	return s
}

// size is the number of bytes the values of the entry take.
func (r *Record) size() int64 {
	n := int64(len(r.DN))
	for k, a := range r.attrs {
		n += int64(len(k))
		for _, v := range a.values {
			n += int64(len(v))
		}
	}
	return n
}

// rename moves the values of the attribute from into the attribute to,
// in place of its own values (Map); one of lockAttrs stays as well.
func (r *Record) rename(from, to string) {
	k := strings.ToLower(from)
	a := r.attrs[k]
	if a == nil || strings.EqualFold(from, to) {
		return
	}
	if !slices.Contains(lockAttrs, k) {
		delete(r.attrs, k)
		r.order = slices.DeleteFunc(r.order, func(n string) bool { return n == k })
	}
	t := strings.ToLower(to)
	if old := r.attrs[t]; old != nil {
		old.values = a.values
		return
	}
	r.attrs[t] = &attr{name: to, values: a.values}
	r.order = append(r.order, t)
}
