// Package store keeps ALDAP's own data in encrypted files (SPEC §16).
//
// The store is a directory with vault.db and replica.db, bbolt files
// owned by one process. replica.db holds the directory copies (SPEC
// §17.1) and is sealed with the same data key; it is created on the first
// Open. Its open header holds the store identifier, the schema version,
// the data key (DEK) wrapped by the key-encryption key (KEK) and a key
// check value. The KEK is derived from two halves that live only in
// memory: KEK = HKDF-SHA256(half1 ‖ half2, salt = store id,
// info = "aldap-kek-v1"). Every value is sealed with AES-256-GCM under the
// DEK and a fresh nonce; the additional data is the bucket name and the
// record key, so a value moved to another place does not open.
//
// directory.db holds the own directory of server.mode = standalone and is
// opened only by OpenDirectory (directory.go); it is sealed the same way.
//
// Record keys stay readable without the key (SPEC §16.1: the key of an
// account record is its objectGUID), so the set of keys of a bucket is
// known while the store is locked.
package store

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"
	bolterr "go.etcd.io/bbolt/errors"
)

// File names inside the store directory.
const (
	VaultFile   = "vault.db"
	ReplicaFile = "replica.db"
)

// SchemaVersion is the newest schema this binary reads and writes.
// Migrations only add; a newer schema is refused.
const SchemaVersion = 23

// Buckets of vault.db known to this schema.
const (
	// BucketBlocks holds ALDAP blocks (SPEC §17.4), keyed by account key.
	BucketBlocks = "blocks"
	// BucketAdmins holds the administrator selection (SPEC §17.1), keyed
	// by account key (schema 2).
	BucketAdmins = "admins"
	// BucketPasswords holds the own passwords (SPEC §18.3): the argon2id
	// hash and the history of an account, keyed by account key (schema 3).
	BucketPasswords = "passwords"
	// BucketLinks holds the links for setting a password (SPEC §18.5),
	// keyed by account key (schema 3).
	BucketLinks = "links"
	// BucketTOTP holds the 2FA secrets (SPEC §19.1), keyed by account key
	// (schema 3).
	BucketTOTP = "totp"
	// BucketSettings holds the settings that override the configuration
	// (SPEC §18.2, §18.4), keyed by setting name (schema 3).
	BucketSettings = "settings"
	// BucketWebCounters holds the counters of failed sign-ins of the web
	// containers (SPEC §20.2), keyed by application and address or
	// account (schema 4).
	BucketWebCounters = "web_counters"
	// BucketPrivacy holds the personal data records (SPEC §27): the
	// settings of the section and the data processing notice with its
	// versions (schema 5).
	BucketPrivacy = "privacy"
	// BucketNoticeAcks holds the records of acknowledgement of the data
	// processing notice (SPEC §27.2), keyed by account key (schema 5).
	BucketNoticeAcks = "notice_acks"
	// BucketPrivacyLog holds the log of actions with personal data (SPEC
	// §27.6), keyed by account key, time and a random suffix (schema 6).
	BucketPrivacyLog = "privacy_log"
	// BucketDataRequests holds the data requests of people (SPEC §27.4),
	// keyed by request id (schema 6).
	BucketDataRequests = "data_requests"
	// BucketDataCopies holds the prepared copies of data of people (SPEC
	// §27.3) until they are downloaded or expire, keyed by request id
	// (schema 7).
	BucketDataCopies = "data_copies"
	// BucketPlannedDeletion holds the accounts that lost access with the
	// terms of their data (SPEC §27.5), keyed by account key, and the
	// state of the passes of deletion (schema 8).
	BucketPlannedDeletion = "planned_deletion"
	// BucketConsolePasswords holds the passwords of the admin console
	// (SPEC §32.2): the argon2id hash and the history of an account with a
	// role, keyed by account key (schema 9).
	BucketConsolePasswords = "console_passwords"
	// BucketConsoleLinks holds the links for signing in to the admin
	// console (SPEC §32.1, §32.2), keyed by account key (schema 9).
	BucketConsoleLinks = "console_links"
	// BucketActivity holds the mark of activity of an account (SPEC
	// §32.3): the times of its first and last action and of its last
	// sign-in to the console, without what the actions were; keyed by
	// account key (schema 10).
	BucketActivity = "activity"
	// BucketAccessLost holds the accounts that left the copies or the
	// selection of administrators with traces of activity (SPEC §32.3):
	// who they were, the role they had, when and why; keyed by account
	// key (schema 10).
	BucketAccessLost = "access_lost"
	// BucketConsoleApps holds the applications created in the admin
	// console and the values the console set over the applications and
	// settings of the file (SPEC §32.11), with the technical passwords of
	// the applications; keyed by kind and name (schema 11).
	BucketConsoleApps = "console_apps"
	// BucketAppPasswords holds the passwords of applications (SPEC §31.6):
	// per account key, the argon2id hash, the history and the times of
	// each profile's password (schema 12).
	BucketAppPasswords = "app_passwords"
	// BucketConsoleConfig holds the drafts of the console, one per
	// account key, and the values of the console over keys of the
	// configuration file (SPEC §33.6); keyed by kind and name (schema 13).
	BucketConsoleConfig = "console_config"
	// BucketInactivity holds the lock for inactivity (SPEC §34): the locks
	// of accounts and of their access to applications, the last bind of
	// an account in each application, when an account first had access
	// and since when each limit is in force; keyed by kind, profile and
	// account key (schema 14).
	BucketInactivity = "inactivity"
	// BucketSigninHistory holds the sign-in history (SPEC §38.5): sign-ins,
	// refusals, locks and their removal; keyed by the time of the record
	// and a random suffix, so the keys name nobody (schema 15).
	BucketSigninHistory = "signin_history"
	// BucketTOTPLinks holds the links for connecting 2FA (SPEC §35.4),
	// keyed by account key (schema 16).
	BucketTOTPLinks = "totp_links"
	// BucketBrowsers holds the trusted browsers of people (SPEC §39.1):
	// the public halves of the keys of their browsers and the days of
	// their sign-ins, keyed by account key (schema 17).
	BucketBrowsers = "browsers"
	// BucketSystems holds the trusted systems people connected with a code
	// (SPEC §36.7), keyed by account key (schema 18).
	BucketSystems = "systems"
	// BucketChangeValues holds the log of values (SPEC §42.3): the values
	// before and after a change; keyed by the time of the record and a
	// random suffix, so the keys name nobody (schema 19).
	BucketChangeValues = "change_values"
	// BucketPrivacyChain holds the chain of the log of actions with
	// personal data (SPEC §42.4): the links that hold the hash of every
	// entry and of the link before, keyed by number (schema 20).
	BucketPrivacyChain = "privacy_chain"
	// BucketSigninChain and BucketValuesChain hold the chains of the
	// sign-in history and of the log of values (SPEC §43.6), keyed by
	// number (schema 21).
	BucketSigninChain = "signin_chain"
	BucketValuesChain = "values_chain"
	// BucketLogins holds the names an account signed in with, former ones
	// included, so that a refused sign-in under a former name is found with
	// its person (SPEC §38.5); keyed by account key (schema 22).
	BucketLogins = "logins"
	// BucketNameHeld holds the accounts with a name that belonged to another
	// entry, which wait for a decision of an administrator (SPEC §50.3),
	// keyed by account key (schema 23).
	BucketNameHeld = "name_held"
	// BucketLinkOnly holds the accounts whose password and 2FA start with a
	// link of an administrator alone (SPEC §50.3), keyed by account key
	// (schema 23).
	BucketLinkOnly = "link_only"
	// BucketReplica holds the directory copy of each profile, keyed by
	// profile name. It lives in replica.db.
	BucketReplica = "replica"
)

// dataBuckets are created by Init and by the migrations.
var dataBuckets = []string{BucketBlocks, BucketAdmins, BucketPasswords, BucketLinks, BucketTOTP, BucketSettings, BucketWebCounters, BucketPrivacy, BucketNoticeAcks, BucketPrivacyLog, BucketDataRequests, BucketDataCopies, BucketPlannedDeletion, BucketConsolePasswords, BucketConsoleLinks, BucketActivity, BucketAccessLost, BucketConsoleApps, BucketAppPasswords, BucketConsoleConfig, BucketInactivity, BucketSigninHistory, BucketTOTPLinks, BucketBrowsers, BucketSystems, BucketChangeValues, BucketPrivacyChain, BucketSigninChain, BucketValuesChain, BucketLogins, BucketNameHeld, BucketLinkOnly}

// Sentinel errors, matched with errors.Is. None of them carries a value
// of a record or a key.
var (
	ErrNotInitialized = errors.New("store is not initialized: run aldapctl store init")
	ErrExists         = errors.New("store already exists")
	ErrInUse          = errors.New("store is in use by another process")
	ErrWrongKey       = errors.New("the key halves do not open this store (wrong key half)")
	ErrCorrupted      = errors.New("store file is damaged")
	ErrNewerSchema    = errors.New("store was written by a newer version of Insigno")
	ErrLocked         = errors.New("store is locked: the second key half is not available")
	ErrNotFound       = errors.New("record not found")
	ErrPermissions    = errors.New("store permissions are too open")
	ErrNetworkFS      = errors.New("store directory is on a network file system")
	ErrClosed         = errors.New("store is closed")
	// ErrKeyUnchanged: Rekey failed before it replaced vault.db, so the
	// previous halves still open the store.
	ErrKeyUnchanged = errors.New("the store keeps its previous key")
)

// lockTimeout is how long Open waits for the file lock of another process.
const lockTimeout = 200 * time.Millisecond

// Store is an open store. It is safe for concurrent use.
type Store struct {
	dir string
	db  *bolt.DB
	rdb *bolt.DB // replica.db
	ddb *bolt.DB // directory.db, standalone only (nil otherwise)
	hdr header

	// fmu is held for reading by every use of db and for writing by Rekey,
	// which puts a new vault.db in its place, and by Close.
	fmu sync.RWMutex
	// wmu is held for reading by every write transaction and for writing
	// by Backup while it starts the read transactions of all files, so
	// that the copy of every file is taken at one moment.
	wmu sync.RWMutex
	// afterBackupFile is called by Backup after each file (tests).
	afterBackupFile func(name string)

	mu   sync.RWMutex
	aead cipher.AEAD // nil while locked
	mac  []byte      // key of MAC, derived from the data key; nil while locked
}

// Init creates the store directory (0700) and an empty vault.db (0600)
// whose key is derived from half1 and half2. An existing vault.db is never
// overwritten.
func Init(dir string, half1, half2 []byte) error {
	if err := checkHalf(half1); err != nil {
		return fmt.Errorf("half1: %w", err)
	}
	if err := checkHalf(half2); err != nil {
		return fmt.Errorf("half2: %w", err)
	}
	if err := mkPrivate(dir); err != nil {
		return fmt.Errorf("store directory: %w", err)
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, VaultFile)
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("%s: %w", path, ErrExists)
	}
	db, err := openFile(path, openExclusive)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s: %w", path, ErrExists)
		}
		return fmt.Errorf("create %s: %w", path, err)
	}
	hdr, err := newHeader(half1, half2)
	if err == nil {
		err = db.Update(func(tx *bolt.Tx) error {
			if err := hdr.write(tx); err != nil {
				return err
			}
			for _, b := range dataBuckets {
				if _, err := tx.CreateBucket([]byte(b)); err != nil {
					return err
				}
			}
			return nil
		})
	}
	cerr := db.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		// The file was created by this call a moment ago; a partial store
		// must not be mistaken for an initialized one.
		_ = os.Remove(path) //nolint:errcheck // best effort rollback of the file this call created
		return fmt.Errorf("initialize store: %w", err)
	}
	return nil
}

// Open opens an initialized store locked: record keys are readable,
// values are not until Unlock. A second process on the same files gets
// ErrInUse.
func Open(dir string) (*Store, error) {
	if err := checkDir(dir); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, VaultFile)
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("%s: %w", path, ErrNotInitialized)
	case err != nil:
		return nil, fmt.Errorf("%s: %w", path, err)
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%s: not a regular file: %w", path, ErrCorrupted)
	}
	if err := checkFileMode(path, fi); err != nil {
		return nil, err
	}
	db, err := openBolt(path, fi.Size())
	if errors.Is(err, ErrCorrupted) {
		return nil, fmt.Errorf("%w (restore %s from a backup)", err, VaultFile)
	}
	if err != nil {
		return nil, err
	}
	s := &Store{dir: dir, db: db}
	err = s.view(func(tx *bolt.Tx) error {
		h, err := readHeader(tx)
		s.hdr = h
		return err
	})
	if err == nil && s.hdr.schema > SchemaVersion {
		err = fmt.Errorf("schema %d, this binary reads up to %d: %w", s.hdr.schema, SchemaVersion, ErrNewerSchema)
	}
	if err == nil && s.hdr.schema < SchemaVersion {
		err = s.migrate()
	}
	if err == nil {
		s.rdb, err = openReplica(filepath.Join(dir, ReplicaFile))
	}
	if err != nil {
		_ = db.Close() //nolint:errcheck // the open error is the one to report
		return nil, err
	}
	removeCopies(dir)
	return s, nil
}

// openReplica opens replica.db, creating it (0600) on the first open. A
// damaged file is not replaced: the error names it, and the operator moves
// it aside (the copies are rebuilt from the directory).
func openReplica(path string) (*bolt.DB, error) {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		db, err := openFile(path, openExclusive)
		if err != nil {
			return nil, fmt.Errorf("create %s: %w", path, err)
		}
		if err := db.Update(func(tx *bolt.Tx) error {
			_, err := tx.CreateBucketIfNotExists([]byte(BucketReplica))
			return err
		}); err != nil {
			_ = db.Close() //nolint:errcheck // the create error is the one to report
			return nil, fmt.Errorf("create %s: %w", path, err)
		}
		return db, nil
	case err != nil:
		return nil, fmt.Errorf("%s: %w", path, err)
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%s: not a regular file: %w", path, ErrCorrupted)
	}
	if err := checkFileMode(path, fi); err != nil {
		return nil, err
	}
	db, err := openBolt(path, fi.Size())
	if err != nil {
		return nil, fmt.Errorf("%w (move %s aside: the directory copies are rebuilt by the next sync)", err, ReplicaFile)
	}
	return db, nil
}

// openBolt opens a store file of size bytes without creating it and maps
// bbolt's errors.
func openBolt(path string, size int64) (*bolt.DB, error) {
	var err error
	if size > 0 { // an empty file is left to bbolt, which initializes it
		err = checkLength(path)
	}
	var db *bolt.DB
	if err == nil {
		db, err = safeOpen(path)
	}
	switch {
	case err == nil:
		return db, nil
	case errors.Is(err, bolterr.ErrTimeout):
		return nil, fmt.Errorf("%s: %w", path, ErrInUse)
	case errors.Is(err, ErrInUse):
		return nil, fmt.Errorf("%s: %w", path, err)
	case errors.Is(err, os.ErrNotExist):
		return nil, fmt.Errorf("%s: %w", path, ErrNotInitialized)
	case errors.Is(err, ErrCorrupted):
		return nil, fmt.Errorf("%s: %w", path, err)
	case errors.Is(err, bolterr.ErrInvalid), errors.Is(err, bolterr.ErrChecksum), errors.Is(err, bolterr.ErrVersionMismatch):
		return nil, fmt.Errorf("%s: %w", path, ErrCorrupted)
	default:
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
}

// checkLength refuses a file shorter than its meta page says it is: an
// interrupted copy or restore. bbolt maps the file and trusts its page
// ids, and a page past the end of the file faults, which the runtime
// turns into the end of the whole process, not into a panic. A read-only
// open reads the two meta pages only; the length is taken from the file
// bbolt locked.
func checkLength(path string) (err error) {
	defer recoverCorrupted(&err)
	var f *os.File
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: true, Timeout: lockTimeout, OpenFile: func(name string, flag int, perm os.FileMode) (*os.File, error) {
		var err error
		f, err = openNoCreate(name, flag, perm)
		return f, err
	}})
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }() //nolint:errcheck // read-only; the length is the result
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	return db.View(func(tx *bolt.Tx) error {
		if fi.Size() < tx.Size() {
			return fmt.Errorf("%w: it is cut short at %d of %d bytes", ErrCorrupted, fi.Size(), tx.Size())
		}
		return nil
	})
}

// safeOpen turns a panic of bbolt on a damaged file into ErrCorrupted. A
// file that was replaced while this process waited for its lock (Rekey
// renames a new vault.db over the locked one) is in use: the lock is only
// good for the file the path names now.
func safeOpen(path string) (db *bolt.DB, err error) {
	defer func() {
		if r := recover(); r != nil {
			db, err = nil, ErrCorrupted
		}
	}()
	var f *os.File
	db, err = openFile(path, func(name string, flag int, perm os.FileMode) (*os.File, error) {
		var err error
		f, err = openNoCreate(name, flag, perm)
		return f, err
	})
	if err != nil {
		return nil, err
	}
	locked, ferr := f.Stat()
	named, perr := os.Stat(path)
	if ferr != nil || perr != nil || !os.SameFile(locked, named) {
		_ = db.Close() //nolint:errcheck // the file is not the one to use
		return nil, fmt.Errorf("%w: the file was replaced while waiting for its lock", ErrInUse)
	}
	return db, nil
}

// mapRoom is the address space a file of the store is mapped with when it
// opens; it takes no memory and no disk. bbolt maps a file anew when it
// outgrows its map, and for that a write waits for every read that goes on,
// and every new read for the write: with a check of a large log or a backup
// among them, the sign-ins would wait too.
const mapRoom = 1 << 30

// growStep is how much a file grows at once beyond what a write needs.
const growStep = 256 << 10

// openFile opens the file of the store at path, for reading and writing.
func openFile(path string, open func(string, int, os.FileMode) (*os.File, error)) (*bolt.DB, error) {
	o := &bolt.Options{Timeout: lockTimeout, OpenFile: open}
	// Windows makes a file as large as its map, and a 32-bit process has no
	// room for it.
	room := runtime.GOOS != "windows" && strconv.IntSize == 64
	if room {
		o.InitialMmapSize = mapRoom
	}
	db, err := bolt.Open(path, 0o600, o)
	if err != nil {
		return nil, err
	}
	if room {
		// With a map larger than the default step every file would be at
		// least that step large.
		db.AllocSize = growStep
	}
	return db, nil
}

func openNoCreate(name string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(name, flag&^os.O_CREATE, perm) //nolint:gosec // G304: a file of the store, named by its constants
}

func openExclusive(name string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(name, flag|os.O_CREATE|os.O_EXCL, perm) //nolint:gosec // G304: a file of the store, named by its constants
}

// migrate brings an older schema up to SchemaVersion; steps only add.
func (s *Store) migrate() error {
	return s.update(func(tx *bolt.Tx) error {
		for _, b := range dataBuckets {
			if _, err := tx.CreateBucketIfNotExists([]byte(b)); err != nil {
				return err
			}
		}
		s.hdr.schema = SchemaVersion
		return s.hdr.write(tx)
	})
}

// Close closes the files and forgets the data key.
func (s *Store) Close() error {
	s.mu.Lock()
	s.aead = nil
	clear(s.mac)
	s.mac = nil
	s.mu.Unlock()
	s.fmu.Lock()
	defer s.fmu.Unlock()
	err := s.db.Close()
	if s.rdb != nil {
		err = errors.Join(err, s.rdb.Close())
	}
	if s.ddb != nil {
		err = errors.Join(err, s.ddb.Close())
		s.ddb = nil
	}
	return err
}

// Dir is the store directory.
func (s *Store) Dir() string { return s.dir }

// ID is the store identifier (hex), not a secret.
func (s *Store) ID() string { return s.hdr.idHex() }

// Schema is the schema version of the open store.
func (s *Store) Schema() int { return int(s.hdr.schema) }

// Locked reports whether values cannot be read or written yet.
func (s *Store) Locked() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.aead == nil
}

// Unlock derives the KEK from the halves, checks it against the header and
// unwraps the data key. On an unlocked store it only checks that the
// halves are the same key. ErrWrongKey and ErrCorrupted tell a wrong half
// from a damaged file.
func (s *Store) Unlock(half1, half2 []byte) error {
	dek, err := s.hdr.open(half1, half2)
	if err != nil {
		return err
	}
	defer clear(dek)
	aead, err := newAEAD(dek)
	if err != nil {
		return err
	}
	mac, err := hkdf.Key(sha256.New, dek, s.hdr.id[:], macInfo, 32)
	if err != nil {
		return err
	}
	s.mu.Lock()
	if s.aead == nil {
		s.aead, s.mac = aead, mac
	} else {
		clear(mac)
	}
	s.mu.Unlock()
	return nil
}

// macInfo labels the key of MAC in its derivation from the data key.
const macInfo = "aldap-mac-v1"

// MAC returns HMAC-SHA256 of the parts under a key derived from the data
// key (HKDF-SHA256, info "aldap-mac-v1"): what the store keeps in place of
// a value that must not be readable even with the store open (the code of
// a password link, SPEC §18.5). label separates the uses; every part is
// length-prefixed, so two different lists of parts never collide. Rekey
// keeps the data key, so the values stay valid.
func (s *Store) MAC(label string, parts ...[]byte) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.mac == nil {
		return nil, ErrLocked
	}
	m := hmac.New(sha256.New, s.mac)
	var n [8]byte
	write := func(b []byte) {
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		m.Write(n[:])
		m.Write(b)
	}
	write([]byte(label))
	for _, p := range parts {
		write(p)
	}
	return m.Sum(nil), nil
}

// Rekey wraps the data key under the KEK of new halves (SPEC §16.2); the
// records are not re-encrypted. The old halves must open the store.
//
// vault.db is written anew (replaceVault): an update in place would only
// free the page with the previous wrapped data key, and the file and its
// later copies would keep it. An error that wraps ErrKeyUnchanged left
// vault.db as it was; after any other error the new halves may be the ones
// that open it.
func (s *Store) Rekey(oldHalf1, oldHalf2, newHalf1, newHalf2 []byte) error {
	if err := checkHalf(newHalf1); err != nil {
		return fmt.Errorf("%w: new half1: %w", ErrKeyUnchanged, err)
	}
	if err := checkHalf(newHalf2); err != nil {
		return fmt.Errorf("%w: new half2: %w", ErrKeyUnchanged, err)
	}
	dek, err := s.hdr.open(oldHalf1, oldHalf2)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyUnchanged, err)
	}
	defer clear(dek)
	next, err := s.hdr.rewrap(dek, newHalf1, newHalf2)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrKeyUnchanged, err)
	}
	s.fmu.Lock()
	defer s.fmu.Unlock()
	return s.replaceVault(next)
}

// Get returns the value of key in bucket.
func (s *Store) Get(bucket, key string) ([]byte, error) {
	aead, err := s.key()
	if err != nil {
		return nil, err
	}
	var out []byte
	err = s.viewIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return ErrNotFound
		}
		v := b.Get([]byte(key))
		if v == nil {
			return ErrNotFound
		}
		pt, err := unseal(aead, bucket, key, v)
		out = pt
		return err
	})
	return out, err
}

// Put seals value and stores it under key in bucket.
func (s *Store) Put(bucket, key string, value []byte) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	if key == "" {
		return errors.New("empty record key")
	}
	sealed, err := seal(aead, bucket, key, value)
	if err != nil {
		return err
	}
	return s.updateIn(bucket, func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		return b.Put([]byte(key), sealed)
	})
}

// PutMany seals and stores records in bucket in one transaction.
func (s *Store) PutMany(bucket string, records map[string][]byte) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return nil
	}
	sealed := make(map[string][]byte, len(records))
	for k, v := range records {
		if k == "" {
			return errors.New("empty record key")
		}
		if sealed[k], err = seal(aead, bucket, k, v); err != nil {
			return err
		}
	}
	return s.updateIn(bucket, func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		for k, v := range sealed {
			if err := b.Put([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReplaceBucket replaces every record of bucket with records in one
// transaction: a reader sees the old set or the new one, never a mix.
func (s *Store) ReplaceBucket(bucket string, records map[string][]byte) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	sealed := make(map[string][]byte, len(records))
	for k, v := range records {
		if k == "" {
			return errors.New("empty record key")
		}
		if sealed[k], err = seal(aead, bucket, k, v); err != nil {
			return err
		}
	}
	return s.updateIn(bucket, func(tx *bolt.Tx) error {
		if tx.Bucket([]byte(bucket)) != nil {
			if err := tx.DeleteBucket([]byte(bucket)); err != nil {
				return err
			}
		}
		b, err := tx.CreateBucket([]byte(bucket))
		if err != nil {
			return err
		}
		for k, v := range sealed {
			if err := b.Put([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
}

// Update seals and stores puts and removes deletes in bucket in one
// transaction: a reader sees every change or none. A key in both is
// stored.
func (s *Store) Update(bucket string, puts map[string][]byte, deletes []string) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	sealed := make(map[string][]byte, len(puts))
	for k, v := range puts {
		if k == "" {
			return errors.New("empty record key")
		}
		if sealed[k], err = seal(aead, bucket, k, v); err != nil {
			return err
		}
	}
	return s.updateIn(bucket, func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(bucket))
		if err != nil {
			return err
		}
		for _, k := range deletes {
			if err := b.Delete([]byte(k)); err != nil {
				return err
			}
		}
		for k, v := range sealed {
			if err := b.Put([]byte(k), v); err != nil {
				return err
			}
		}
		return nil
	})
}

// Delete removes key from bucket; a missing key is ErrNotFound.
func (s *Store) Delete(bucket, key string) error {
	if _, err := s.key(); err != nil {
		return err
	}
	return s.updateIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil || b.Get([]byte(key)) == nil {
			return ErrNotFound
		}
		return b.Delete([]byte(key))
	})
}

// DeleteMany removes keys from bucket in one transaction; keys that are
// not there are skipped.
func (s *Store) DeleteMany(bucket string, keys []string) error {
	if _, err := s.key(); err != nil {
		return err
	}
	if len(keys) == 0 {
		return nil
	}
	return s.updateIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		for _, k := range keys {
			if err := b.Delete([]byte(k)); err != nil {
				return err
			}
		}
		return nil
	})
}

// marksBucket holds the marks: names without a value that are neither
// secret nor sealed, so they are written and read while the store is locked.
// What a mark says is not proven by the key of the store: it may only make
// the core more careful, never less.
const marksBucket = "marks"

// Mark notes name; a mark that is there stays.
func (s *Store) Mark(name string) error {
	return s.update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists([]byte(marksBucket))
		if err != nil || b.Get([]byte(name)) != nil {
			return err
		}
		return b.Put([]byte(name), []byte{})
	})
}

// Marks lists the marks that begin with prefix.
func (s *Store) Marks(prefix string) ([]string, error) {
	keys, err := s.Keys(marksBucket)
	return slices.DeleteFunc(keys, func(k string) bool { return !strings.HasPrefix(k, prefix) }), err
}

// ForEach calls fn with every record of bucket in key order. A record that
// does not open stops the walk with ErrCorrupted.
func (s *Store) ForEach(bucket string, fn func(key string, value []byte) error) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	return s.viewIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return nil // nested bucket
			}
			pt, err := unseal(aead, bucket, string(k), v)
			if err != nil {
				return err
			}
			return fn(string(k), pt)
		})
	})
}

// ReadEach calls fn with every record of bucket that can be read and returns
// the keys of the others: those that do not open and those fn answers
// ErrCorrupted for. Any other error of fn ends the walk.
func (s *Store) ReadEach(bucket string, fn func(key string, value []byte) error) (unread []string, err error) {
	aead, err := s.key()
	if err != nil {
		return nil, err
	}
	err = s.viewIn(bucket, func(tx *bolt.Tx) error {
		unread = nil
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if v == nil {
				return nil // nested bucket
			}
			pt, err := unseal(aead, bucket, string(k), v)
			if err == nil {
				err = fn(string(k), pt)
			}
			if errors.Is(err, ErrCorrupted) {
				unread = append(unread, string(k))
				return nil
			}
			return err
		})
	})
	return unread, err
}

// ForEachPrefix calls fn with every record of bucket whose key starts with
// prefix, in key order. A record that does not open stops the walk with
// ErrCorrupted.
func (s *Store) ForEachPrefix(bucket, prefix string, fn func(key string, value []byte) error) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	return s.viewIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		p := []byte(prefix)
		for k, v := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, v = c.Next() {
			if v == nil {
				continue // nested bucket
			}
			pt, err := unseal(aead, bucket, string(k), v)
			if err != nil {
				return err
			}
			if err := fn(string(k), pt); err != nil {
				return err
			}
		}
		return nil
	})
}

// ErrStop ends a walk of ForEachRange without an error.
var ErrStop = errors.New("store: stop the walk")

// ForEachRange calls fn with every record of bucket whose key is at least
// from and less than to (an empty to: no upper bound), in key order or,
// with reverse, from the last. fn returning ErrStop ends the walk with no
// error. A record that does not open stops the walk with ErrCorrupted.
func (s *Store) ForEachRange(bucket, from, to string, reverse bool, fn func(key string, value []byte) error) error {
	aead, err := s.key()
	if err != nil {
		return err
	}
	err = s.viewIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		lo, hi := []byte(from), []byte(to)
		inside := func(k []byte) bool {
			return k != nil && bytes.Compare(k, lo) >= 0 && (len(hi) == 0 || bytes.Compare(k, hi) < 0)
		}
		var k, v []byte
		switch {
		case !reverse:
			k, v = c.Seek(lo)
		case len(hi) == 0:
			k, v = c.Last()
		default:
			// The last key before hi.
			if sk, _ := c.Seek(hi); sk == nil {
				k, v = c.Last()
			} else {
				k, v = c.Prev()
			}
		}
		for ; inside(k); k, v = step(c, reverse) {
			if v == nil {
				continue // nested bucket
			}
			pt, err := unseal(aead, bucket, string(k), v)
			if err != nil {
				return err
			}
			if err := fn(string(k), pt); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, ErrStop) {
		return nil
	}
	return err
}

func step(c *bolt.Cursor, reverse bool) ([]byte, []byte) {
	if reverse {
		return c.Prev()
	}
	return c.Next()
}

// DeleteBefore deletes the records of bucket whose key is less than key,
// at most limit of them (limit <= 0: all), and returns how many went;
// it opens no record.
func (s *Store) DeleteBefore(bucket, key string, limit int) (int, error) {
	if _, err := s.key(); err != nil {
		return 0, err
	}
	n := 0
	err := s.updateIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		c := b.Cursor()
		end := []byte(key)
		for k, _ := c.First(); k != nil && bytes.Compare(k, end) < 0 && (limit <= 0 || n < limit); k, _ = c.First() {
			if err := c.Delete(); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// HasPrefix reports whether bucket holds a key that starts with prefix;
// it opens no record.
func (s *Store) HasPrefix(bucket, prefix string) (bool, error) {
	if _, err := s.key(); err != nil {
		return false, err
	}
	found := false
	err := s.viewIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		k, _ := b.Cursor().Seek([]byte(prefix))
		found = k != nil && bytes.HasPrefix(k, []byte(prefix))
		return nil
	})
	return found, err
}

// Keys lists the record keys of bucket; it works while the store is locked.
func (s *Store) Keys(bucket string) ([]string, error) {
	var out []string
	err := s.viewIn(bucket, func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte(bucket))
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if v != nil {
				out = append(out, string(k))
			}
			return nil
		})
	})
	sort.Strings(out)
	return out, err
}

func (s *Store) key() (cipher.AEAD, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.aead == nil {
		return nil, ErrLocked
	}
	return s.aead, nil
}

// view and update run a bbolt transaction and turn a panic of bbolt on a
// damaged page into ErrCorrupted.
func (s *Store) view(fn func(*bolt.Tx) error) (err error) {
	defer recoverCorrupted(&err)
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	return s.db.View(fn)
}

func (s *Store) update(fn func(*bolt.Tx) error) (err error) {
	defer recoverCorrupted(&err)
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	s.wmu.RLock()
	defer s.wmu.RUnlock()
	return s.db.Update(fn)
}

// fileOf returns the file a bucket lives in.
func (s *Store) fileOf(bucket string) *bolt.DB {
	if bucket == BucketReplica {
		return s.rdb
	}
	return s.db
}

func (s *Store) viewIn(bucket string, fn func(*bolt.Tx) error) (err error) {
	defer recoverCorrupted(&err)
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	return s.fileOf(bucket).View(fn)
}

func (s *Store) updateIn(bucket string, fn func(*bolt.Tx) error) (err error) {
	defer recoverCorrupted(&err)
	s.fmu.RLock()
	defer s.fmu.RUnlock()
	s.wmu.RLock()
	defer s.wmu.RUnlock()
	return s.fileOf(bucket).Update(fn)
}

func recoverCorrupted(err *error) {
	if r := recover(); r != nil {
		*err = ErrCorrupted
	}
}

// Value sealing: version byte, 12-byte nonce, AES-256-GCM ciphertext.
const sealVersion = 1

func newAEAD(k []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// recordAAD binds a value to its bucket and key: bucket ‖ 0x00 ‖ key
// (bucket names never contain 0x00).
func recordAAD(bucket, key string) []byte {
	aad := make([]byte, 0, len(bucket)+1+len(key))
	aad = append(aad, bucket...)
	aad = append(aad, 0)
	return append(aad, key...)
}

func seal(aead cipher.AEAD, bucket, key string, value []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(nonce)+len(value)+aead.Overhead())
	out = append(append(out, sealVersion), nonce...)
	return aead.Seal(out, nonce, value, recordAAD(bucket, key)), nil
}

func unseal(aead cipher.AEAD, bucket, key string, v []byte) ([]byte, error) {
	n := aead.NonceSize()
	if len(v) < 1+n+aead.Overhead() || v[0] != sealVersion {
		return nil, ErrCorrupted
	}
	pt, err := aead.Open(nil, v[1:1+n], v[1+n:], recordAAD(bucket, key))
	if err != nil {
		return nil, ErrCorrupted
	}
	return pt, nil
}

// ctxErr returns the context error, if any (long operations check it).
func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
