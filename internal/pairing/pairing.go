// Package pairing keeps which trusted systems a person connected to the own
// account (identify_by = "pairing", SPEC §36.7). The user page shows a code
// that works once and for a short time; the person types it in the system,
// the system passes it on, and from then on the core tells it the constant
// identifier of the account and takes its answers for it. The codes live in
// memory, the connections in the store.
package pairing

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"aldap/internal/events"
	"aldap/internal/store"
)

const (
	// CodeTerm is how long a code works.
	CodeTerm = 10 * time.Minute
	// CodeLen is the number of characters of a code; people see it in two
	// groups (Format).
	CodeLen = 8
	// alphabet leaves out the characters that look alike.
	alphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
)

// Reasons a connection ended (system_disconnected data.reason).
const (
	EndPerson = "person"
	// EndTOTP: the 2FA the connection was made with is no longer the one
	// in force.
	EndTOTP = "totp"
	// EndRemoved: the system is no longer in the configuration, or no
	// longer connects people with a code.
	EndRemoved = "removed"
)

var (
	// ErrCode refuses a code: unknown, used, expired or made for another
	// system. All look the same.
	ErrCode = errors.New("pairing: the code does not work")
	// ErrNotConnected tells that the system is not connected to the account.
	ErrNotConnected = errors.New("pairing: the system is not connected")
)

// Account is the person who connects a system.
type Account struct {
	Key, Name string
}

// Connection is a system connected to an account.
type Connection struct {
	System string    `json:"system"`
	Since  time.Time `json:"since"`
}

// record holds the connections of one account.
type record struct {
	Name    string       `json:"name"`
	Systems []Connection `json:"systems"`
}

// code is a code that was not used yet.
type code struct {
	acct   Account
	system string
	made   time.Time
}

// Store is what the package needs of the store.
type Store interface {
	Get(bucket, key string) ([]byte, error)
	Put(bucket, key string, value []byte) error
	Delete(bucket, key string) error
	ForEach(bucket string, fn func(key string, value []byte) error) error
}

// Options wire a Service.
type Options struct {
	Events events.Sink
	Now    func() time.Time
	// Rand is the source of the codes (nil = crypto/rand).
	Rand io.Reader
}

// Service keeps the codes and the connections. It is safe for concurrent
// use.
type Service struct {
	st Store
	o  Options
	// mu guards codes and orders the changes of the records.
	mu    sync.Mutex
	codes map[[sha256.Size]byte]code
}

// New returns a service without codes.
func New(st Store, o Options) *Service {
	if o.Events == nil {
		o.Events = events.Discard
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Reader
	}
	return &Service{st: st, o: o, codes: map[[sha256.Size]byte]code{}}
}

// Format is a code as people see it.
func Format(c string) string {
	if len(c) != CodeLen {
		return c
	}
	return c[:CodeLen/2] + "-" + c[CodeLen/2:]
}

// normal is a code as a person or a system may write it: any case, spaces
// and hyphens.
func normal(c string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(strings.ToUpper(strings.TrimSpace(c)))
}

// Issue makes the code that connects system to the account, and returns it
// with the end of its term. An earlier code of the account for the system
// stops working.
func (s *Service) Issue(acct Account, system string) (string, time.Time, error) {
	c, err := s.newCode()
	if err != nil {
		return "", time.Time{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Now()
	for k, v := range s.codes {
		if v.over(now) || v.acct.Key == acct.Key && v.system == system {
			delete(s.codes, k)
		}
	}
	s.codes[sha256.Sum256([]byte(c))] = code{acct: acct, system: system, made: now}
	return c, now.Add(CodeTerm), nil
}

func (c *code) over(now time.Time) bool { return !now.Before(c.made.Add(CodeTerm)) }

func (s *Service) newCode() (string, error) {
	out := make([]byte, 0, CodeLen)
	buf := make([]byte, 2*CodeLen)
	for len(out) < CodeLen {
		if _, err := io.ReadFull(s.o.Rand, buf); err != nil {
			return "", fmt.Errorf("pairing: %w", err)
		}
		for _, b := range buf {
			// Rejection keeps every character equally likely.
			if int(b) < 256-256%len(alphabet) && len(out) < CodeLen {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return string(out), nil
}

// Redeem connects system to the account its person got the code for. May
// decides with the account and the time the code was made whether the
// connection is still allowed; its error is returned and the code is spent.
// ErrCode: the code does not work for this system.
func (s *Service) Redeem(system, typed string, may func(acct Account, made time.Time) error) (Account, error) {
	k := sha256.Sum256([]byte(normal(typed)))
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.o.Now()
	c, ok := s.codes[k]
	if !ok || c.system != system || c.over(now) {
		return Account{}, ErrCode
	}
	delete(s.codes, k)
	if err := may(c.acct, c.made); err != nil {
		return Account{}, err
	}
	r, err := s.load(c.acct.Key)
	if err != nil {
		return Account{}, err
	}
	r.Name = c.acct.Name
	r.Systems = slices.DeleteFunc(r.Systems, func(o Connection) bool { return o.System == system })
	r.Systems = append(r.Systems, Connection{System: system, Since: now.UTC().Truncate(time.Second)})
	if err := s.save(c.acct.Key, r); err != nil {
		return Account{}, err
	}
	s.report(events.SystemConnected, c.acct.Name, system, "")
	return c.acct, nil
}

// List returns the systems connected to the account key since the time
// connected its 2FA was connected, by name. Older connections were made with
// another 2FA: they end here.
func (s *Service) List(key string, connected time.Time) ([]Connection, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, err := s.load(key)
	if err != nil {
		return nil, err
	}
	stale := func(c Connection) bool { return connected.IsZero() || c.Since.Before(connected.Truncate(time.Second)) }
	if err := s.drop(key, r, stale, EndTOTP); err != nil {
		return nil, err
	}
	slices.SortFunc(r.Systems, func(a, b Connection) int { return cmp.Compare(a.System, b.System) })
	return r.Systems, nil
}

// Connected reports whether system is connected to the account key since
// the time connected (List).
func (s *Service) Connected(key, system string, connected time.Time) (bool, error) {
	list, err := s.List(key, connected)
	return slices.ContainsFunc(list, func(c Connection) bool { return c.System == system }), err
}

// Disconnect ends the connection of system to the account key for its
// person; ErrNotConnected when there is none.
func (s *Service) Disconnect(key, system string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.codes {
		if c.acct.Key == key && c.system == system {
			delete(s.codes, k)
		}
	}
	r, err := s.load(key)
	if err != nil {
		return err
	}
	of := func(c Connection) bool { return c.System == system }
	if !slices.ContainsFunc(r.Systems, of) {
		return ErrNotConnected
	}
	return s.drop(key, r, of, EndPerson)
}

// Keep ends the connections and the codes of every system but systems: a
// system called like a former one later starts without them.
func (s *Service) Keep(systems []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	gone := func(c Connection) bool { return !slices.Contains(systems, c.System) }
	for k, c := range s.codes {
		if !slices.Contains(systems, c.system) {
			delete(s.codes, k)
		}
	}
	change := map[string]*record{}
	err := s.st.ForEach(store.BucketSystems, func(key string, raw []byte) error {
		r, err := decode(raw)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(r.Systems, gone) {
			change[key] = r
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("connected systems: %w", err)
	}
	for _, key := range slices.Sorted(maps.Keys(change)) {
		if err := s.drop(key, change[key], gone, EndRemoved); err != nil {
			return err
		}
	}
	return nil
}

// Forget deletes the connections and the codes of an account: its data are
// deleted (SPEC §27.5).
func (s *Service) Forget(key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, c := range s.codes {
		if c.acct.Key == key {
			delete(s.codes, k)
		}
	}
	if err := s.st.Delete(store.BucketSystems, key); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("connected systems: %w", err)
	}
	return nil
}

// drop removes the connections of r that match and reports each.
func (s *Service) drop(key string, r *record, match func(Connection) bool, reason string) error {
	var gone []string
	kept := make([]Connection, 0, len(r.Systems))
	for _, c := range r.Systems {
		if match(c) {
			gone = append(gone, c.System)
			continue
		}
		kept = append(kept, c)
	}
	if len(gone) == 0 {
		return nil
	}
	r.Systems = kept
	if err := s.save(key, r); err != nil {
		return err
	}
	for _, system := range gone {
		s.report(events.SystemDisconnected, r.Name, system, reason)
	}
	return nil
}

func (s *Service) report(kind, account, system, reason string) {
	data := map[string]any{"system": system}
	if reason != "" {
		data["reason"] = reason
	}
	s.o.Events.Emit(events.Event{Event: kind, Level: events.LevelLow, Account: account, Data: data})
}

func (s *Service) load(key string) (*record, error) {
	raw, err := s.st.Get(store.BucketSystems, key)
	if errors.Is(err, store.ErrNotFound) {
		return &record{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("connected systems: %w", err)
	}
	return decode(raw)
}

func decode(raw []byte) (*record, error) {
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("connected systems: %w", store.ErrCorrupted)
	}
	return &r, nil
}

func (s *Service) save(key string, r *record) error {
	if len(r.Systems) == 0 {
		if err := s.st.Delete(store.BucketSystems, key); err != nil && !errors.Is(err, store.ErrNotFound) {
			return fmt.Errorf("connected systems: %w", err)
		}
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := s.st.Put(store.BucketSystems, key, raw); err != nil {
		return fmt.Errorf("connected systems: %w", err)
	}
	return nil
}
