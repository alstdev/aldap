package migrate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"aldap/internal/directory"
	"aldap/internal/events"
	"aldap/internal/vault"
)

// ConfirmTTL is how long the confirmation of a check holds.
const ConfirmTTL = 15 * time.Minute

// Errors of Apply. Both come with a new check: the report and a new
// confirmation.
var (
	// ErrConfirm: the confirmation is missing, damaged, of another file
	// or other options, or expired.
	ErrConfirm = errors.New("migrate: the import needs the confirmation of its check")
	// ErrChanged: the directory changed since the check, so the import
	// would no longer do what was confirmed.
	ErrChanged = errors.New("migrate: the directory changed since the check: check again")
)

// Directory is the own directory an import changes.
type Directory interface {
	Batch(by string, fn func(tx *directory.Tx) error) error
	Guarded(who directory.Caller) *directory.Guarded
}

// Vault keeps the password hashes of an import.
type Vault interface {
	HasOwn(key string) (bool, error)
	HasImported(key, value string) (bool, error)
	// ImportedScheme names the scheme of a value and refuses one that
	// ImportHash would not keep.
	ImportedScheme(value string) (string, error)
	ImportHash(a vault.Account, value string) (bool, error)
}

// Importer imports files into the own directory. It is safe for
// concurrent use; imports run one at a time, over a copy of the directory.
type Importer struct {
	Dir   Directory
	Vault Vault
	// Account names the account of a user for the vault, as the sign-in
	// names it.
	Account func(directory.User) vault.Account
	// PasswordSet is told of a password by gave a user who was there
	// before the import; nil without a log of values.
	PasswordSet func(u directory.User, by string)
	Events      events.Sink
	Logger      *slog.Logger
	Now         func() time.Time
	// Source returns the server of [migration] in force; nil (or a nil
	// result) without one.
	Source func() *Source

	keyOnce sync.Once
	key     []byte
	keyErr  error

	slotOnce sync.Once
	slot     chan struct{}
}

// turn waits until no other import runs: one at a time holds a copy of the
// directory and the entries of its file.
func (im *Importer) turn(ctx context.Context) (func(), error) {
	im.slotOnce.Do(func() { im.slot = make(chan struct{}, 1) })
	select {
	case im.slot <- struct{}{}:
		return func() { <-im.slot }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Result is the answer of Check and Apply: the report, and for a check
// the confirmation Apply needs and when it ends.
type Result struct {
	Report  *Report    `json:"report"`
	Applied bool       `json:"applied"`
	Confirm string     `json:"confirm,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
}

func (im *Importer) now() time.Time {
	if im.Now != nil {
		return im.Now()
	}
	return time.Now()
}

func (im *Importer) log() *slog.Logger {
	if im.Logger != nil {
		return im.Logger
	}
	return slog.Default()
}

// Parse reads a file in the format of o.
func Parse(data []byte, format string) ([]*Record, error) {
	switch format {
	case FormatLDIF:
		return ParseLDIF(data)
	case FormatCSV:
		return ParseCSV(data)
	}
	return nil, fmt.Errorf("migrate: format %q: %w", format, ErrFormat)
}

// load returns the entries of an import and what its confirmation binds
// in place of the file: the file itself, or for FormatLDAP the server and
// what is read from it. An import from the server takes its unit and base
// DN from [migration] into o.
func (im *Importer) load(ctx context.Context, data []byte, o *Options) ([]*Record, []byte, error) {
	if o.Format != FormatLDAP {
		recs, err := Parse(data, o.Format)
		return recs, data, err
	}
	var src *Source
	if im.Source != nil {
		src = im.Source()
	}
	switch {
	case src == nil:
		return nil, nil, ErrNoSource
	case len(data) > 0 || o.Unit != "" || o.BaseDN != "":
		return nil, nil, ErrSourceOptions
	}
	o.BaseDN = src.BaseDN
	if !src.KeepTree && src.TargetUnit != nil {
		id, err := src.TargetUnit()
		if err != nil {
			return nil, nil, err
		}
		o.Unit = id
	}
	recs, err := src.Read(ctx)
	if err != nil {
		return nil, nil, err
	}
	return recs, src.mark(), nil
}

// Check runs the import of data against the directory and keeps nothing.
func (im *Importer) Check(ctx context.Context, data []byte, o Options, by string) (Result, error) {
	done, err := im.turn(ctx)
	if err != nil {
		return Result{}, err
	}
	defer done()
	recs, mark, err := im.load(ctx, data, &o)
	if err != nil {
		return Result{}, err
	}
	rep, _, err := im.run(ctx, recs, o, by, nil)
	if err != nil {
		return Result{}, err
	}
	return im.confirmed(rep, mark, o)
}

// errDryRun makes Batch keep nothing.
var errDryRun = errors.New("dry run")

// run imports recs in one batch. keep decides, with the report in hand,
// whether the changes are kept; nil keeps nothing.
func (im *Importer) run(ctx context.Context, recs []*Record, o Options, by string, keep func(*Report) error) (*Report, []hashTask, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var (
		rep    *Report
		hashes []hashTask
	)
	batch := im.Dir.Batch
	if o.Guarded {
		batch = im.Dir.Guarded(o.Caller).Batch
	}
	err := batch(by, func(tx *directory.Tx) error {
		var err error
		rep, hashes, err = plan(ctx, tx, recs, o, im.Vault, im.Account)
		if err != nil {
			return err
		}
		if keep == nil {
			return errDryRun
		}
		return keep(rep)
	})
	if errors.Is(err, errDryRun) {
		err = nil
	}
	return rep, hashes, err
}

// Apply runs the import of data confirmed by confirm and keeps it: the
// entries in one transaction, then the password hashes. With a confirm
// that does not hold, or a directory that changed since the check, it
// keeps nothing and returns ErrConfirm or ErrChanged with a new check.
func (im *Importer) Apply(ctx context.Context, data []byte, o Options, by, confirm string) (Result, error) {
	done, err := im.turn(ctx)
	if err != nil {
		return Result{}, err
	}
	defer done()
	recs, mark, err := im.load(ctx, data, &o)
	if err != nil {
		return Result{}, err
	}
	var refused error
	rep, hashes, err := im.run(ctx, recs, o, by, func(rep *Report) error {
		if refused = im.verify(confirm, rep, mark, o); refused != nil {
			return refused
		}
		return nil
	})
	if refused == nil && errors.Is(err, directory.ErrBatchChanged) {
		refused = ErrChanged
	}
	if refused != nil {
		res, cerr := im.confirmed(rep, mark, o)
		if cerr != nil {
			return Result{}, cerr
		}
		return res, refused
	}
	if err != nil {
		return Result{}, err
	}
	for _, h := range hashes {
		changed, err := im.Vault.ImportHash(im.Account(h.user), h.value)
		switch {
		case errors.Is(err, vault.ErrHasPassword):
			rep.Passwords.Kept++
		case err != nil:
			rep.Passwords.Failed++
			im.log().Warn("imported password hash not kept", "err", err)
		case changed:
			rep.Passwords.Stored++
			if im.PasswordSet != nil && !h.made {
				im.PasswordSet(h.user, by)
			}
		}
	}
	if im.Events != nil {
		im.Events.Emit(events.Event{Event: events.DirImport, Level: events.LevelMedium, Data: map[string]any{
			"format": o.Format, "by": by,
			"created":   rep.Units.Create + rep.Users.Create + rep.Groups.Create,
			"updated":   rep.Units.Update + rep.Users.Update + rep.Groups.Update,
			"unchanged": rep.Units.Unchanged + rep.Users.Unchanged + rep.Groups.Unchanged,
			"skipped":   rep.Units.Skip + rep.Users.Skip + rep.Groups.Skip,
			"passwords": rep.Passwords.Stored,
		}})
	}
	return Result{Report: rep, Applied: true}, nil
}

// digest is the SHA-256 of a report: what a confirmation confirms.
func digest(rep *Report) ([]byte, error) {
	b, err := json.Marshal(rep)
	if err != nil {
		return nil, fmt.Errorf("migrate: report: %w", err)
	}
	d := sha256.Sum256(b)
	return d[:], nil
}

func (im *Importer) secret() ([]byte, error) {
	im.keyOnce.Do(func() {
		im.key = make([]byte, 32)
		if _, err := rand.Read(im.key); err != nil {
			im.keyErr = fmt.Errorf("migrate: confirmation key: %w", err)
		}
	})
	return im.key, im.keyErr
}

// mac binds the end time, the digest of the report, the file and the
// options.
func (im *Importer) mac(exp int64, dig, data []byte, o Options) ([]byte, error) {
	key, err := im.secret()
	if err != nil {
		return nil, err
	}
	file := sha256.Sum256(data)
	m := hmac.New(sha256.New, key)
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], uint64(exp)) //nolint:gosec // a Unix time
	for _, part := range [][]byte{[]byte("aldap import 1"), e[:], dig, file[:], []byte(o.Format), []byte(strconv.FormatBool(o.Update)), []byte(o.Unit), []byte(o.BaseDN)} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(part))) //nolint:gosec // parts are small
		m.Write(n[:])
		m.Write(part)
	}
	return m.Sum(nil), nil
}

// confirmed returns a check with its confirmation.
func (im *Importer) confirmed(rep *Report, data []byte, o Options) (Result, error) {
	exp := im.now().Add(ConfirmTTL).Truncate(time.Second).UTC()
	dig, err := digest(rep)
	if err != nil {
		return Result{}, err
	}
	mac, err := im.mac(exp.Unix(), dig, data, o)
	if err != nil {
		return Result{}, err
	}
	tok := make([]byte, 0, 8+len(dig)+len(mac))
	tok = binary.BigEndian.AppendUint64(tok, uint64(exp.Unix())) //nolint:gosec // a Unix time
	tok = append(tok, dig...)
	tok = append(tok, mac...)
	return Result{Report: rep, Confirm: base64.RawURLEncoding.EncodeToString(tok), Expires: &exp}, nil
}

// verify checks a confirmation against the report of the run.
func (im *Importer) verify(confirm string, rep *Report, data []byte, o Options) error {
	tok, err := base64.RawURLEncoding.DecodeString(confirm)
	if err != nil || len(tok) != 8+32+32 {
		return ErrConfirm
	}
	exp := int64(binary.BigEndian.Uint64(tok[:8])) //nolint:gosec // compared, not used as a size
	dig, mac := tok[8:40], tok[40:]
	want, err := im.mac(exp, dig, data, o)
	if err != nil {
		return err
	}
	if !hmac.Equal(mac, want) || im.now().Unix() > exp {
		return ErrConfirm
	}
	cur, err := digest(rep)
	if err != nil {
		return err
	}
	if !hmac.Equal(dig, cur) {
		return ErrChanged
	}
	return nil
}
