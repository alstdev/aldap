package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"aldap/internal/config"
	"aldap/internal/keyholder"
	"aldap/internal/secret"
	"aldap/internal/store"
)

// Names of the files the store commands create in --dir.
const (
	half1Name        = "store_half1"
	half2Name        = "store_half2"
	keyholderKeyName = "keyholder_key"
	// keyholderIDLen is the length of a generated slot id: random
	// characters with no meaning.
	keyholderIDLen = 16
)

// API views of the store and the blocks (docs/openapi.yaml).
type storeView struct {
	Mode       string `json:"mode"`
	Configured bool   `json:"configured"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
	Half2      string `json:"half2,omitempty"`
	Schema     int    `json:"schema,omitempty"`
	Blocks     int    `json:"blocks"`
	Admins     int    `json:"admins"`
	// Backup is the state of the scheduled copies; nil while they are off.
	Backup *storeBackupView `json:"backup"`
}

// storeBackupView is the state of the scheduled copies of the store.
type storeBackupView struct {
	Every  string     `json:"every"`
	Keep   int        `json:"keep"`
	Last   *time.Time `json:"last"`
	Stale  bool       `json:"stale"`
	Failed string     `json:"failed"`
	Ahead  int        `json:"ahead"`
}

type blockView struct {
	Account  string     `json:"account"`
	Key      string     `json:"key"`
	DN       string     `json:"dn,omitempty"`
	Upstream string     `json:"upstream,omitempty"`
	Reason   string     `json:"reason"`
	By       string     `json:"by"`
	Source   string     `json:"source"`
	Created  time.Time  `json:"created"`
	Until    *time.Time `json:"until"`
}

func (c *client) Store(ctx context.Context) (storeView, error) {
	var v storeView
	return v, c.getJSON(ctx, "/v1/store", &v)
}

func (c *client) StoreUnlock(ctx context.Context) (storeView, error) {
	var v storeView
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/store/unlock", nil, &v)
}

// backupCopy is a copy of the store written on the server.
type backupCopy struct {
	File  string    `json:"file"`
	Taken time.Time `json:"taken"`
	Bytes int64     `json:"bytes"`
}

func (c *client) BackupNow(ctx context.Context) (backupCopy, error) {
	var v backupCopy
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/store/backup", nil, &v)
}

func (c *client) Blocks(ctx context.Context) ([]blockView, error) {
	var v []blockView
	return v, c.getJSON(ctx, "/v1/blocks", &v)
}

func (c *client) Block(ctx context.Context, account, reason string, until *time.Time) (blockView, error) {
	var v blockView
	req := map[string]any{"account": account, "reason": reason, "until": until}
	return v, c.sendJSON(ctx, http.MethodPost, "/v1/blocks", req, &v)
}

func (c *client) Unblock(ctx context.Context, account string) error {
	return c.sendJSON(ctx, http.MethodDelete, "/v1/blocks/"+url.PathEscape(account), nil, nil)
}

// Download streams a GET answer into w (no size limit, no call timeout:
// ctx bounds it).
func (c *client) Download(ctx context.Context, path string, w io.Writer) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return fmt.Errorf("request %s: %w", path, err)
	}
	c.authorize(req)
	resp, err := c.stream.Do(req)
	if err != nil {
		return c.connError(err)
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // read-only body
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10)) //nolint:errcheck // the status is the error
		return decodeAPIError(resp.StatusCode, b)
	}
	if _, err := io.Copy(w, resp.Body); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	return nil
}

func cmdStoreStatus(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	st, err := c.Store(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(st)
	}
	writeStore(s.out(), st)
	return nil
}

func writeStore(w io.Writer, st storeView) {
	if !st.Configured {
		putf(w, "mode %s  store: not configured\n", dash(st.Mode))
		return
	}
	state := st.State
	if st.Reason != "" {
		state += " (" + st.Reason + ")"
	}
	putf(w, "mode %s  store: %s  second half: %s  schema %d  blocks %d  administrators %d\n", dash(st.Mode), state, dash(st.Half2), st.Schema, st.Blocks, st.Admins)
	writeStoreBackup(w, st.Backup)
}

// writeStoreBackup writes the line of the scheduled copies.
func writeStoreBackup(w io.Writer, b *storeBackupView) {
	if b == nil {
		putln(w, "scheduled copies: off")
		return
	}
	last := "none yet"
	if b.Last != nil {
		last = b.Last.Local().Format(time.DateTime)
	}
	putf(w, "scheduled copies: every %s, keep %d  last successful: %s", b.Every, b.Keep, last)
	if b.Failed != "" {
		putf(w, "  last run failed: %s", b.Failed)
	}
	putln(w, "")
	if b.Stale {
		putln(w, "WARNING: the last successful copy is older than twice the interval; check the directory of copies and the log")
	}
	if b.Ahead > 0 {
		putf(w, "WARNING: %d copies are named with a time after the clock of the server; they do not count and are not removed: check the clock, then remove or rename them\n", b.Ahead)
	}
}

func cmdStoreUnlock(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("request the second key half once more (a Keyholder release counts against its daily limit)"); err != nil {
		return err
	}
	st, err := c.StoreUnlock(s.ctx())
	if err != nil {
		return err
	}
	writeStore(s.out(), st)
	return nil
}

// cmdStoreBackupNow writes a copy into store.backup.dir on the server at
// once (SPEC §16.1, §33.3): the same copy the schedule writes, and keep
// applies, so the oldest copy may go.
func cmdStoreBackupNow(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("write a copy of the store into store.backup.dir now (the oldest copy beyond keep is removed)"); err != nil {
		return err
	}
	cp, err := c.BackupNow(s.ctx())
	if err != nil {
		return err
	}
	putf(s.out(), "copy %s written, %d bytes\n", cp.File, cp.Bytes)
	return nil
}

func cmdStoreBackup(s *session, _ []string) error {
	if s.o.out == "" {
		return usagef("store backup: --out FILE is required")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	// In standalone mode the own directory is in the copy too: a copy
	// without it would not bring the directory back.
	need := []string{store.VaultFile}
	st, err := c.Store(s.ctx())
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	if st.Mode == "standalone" {
		need = append(need, store.DirectoryFile)
	}
	tmp := s.o.out + ".partial"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the file the administrator names on the command line; never an existing one
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	err = c.Download(s.ctx(), "/v1/store/backup", f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = store.CheckBackup(tmp, need...)
	}
	if err == nil {
		err = s.place(tmp)
	}
	if err != nil {
		_ = os.Remove(tmp) //nolint:errcheck // the partial copy this command created
		return fmt.Errorf("backup: %w", err)
	}
	putf(s.out(), "wrote %s\n", s.o.out)
	return nil
}

// place renames a finished temporary file to --out, refusing to replace
// an existing file without --force.
func (s *session) place(tmp string) error {
	if !s.o.force {
		if _, err := os.Lstat(s.o.out); err == nil {
			return fmt.Errorf("%s exists; pass --force to overwrite", s.o.out)
		}
	}
	return os.Rename(tmp, s.o.out)
}

func cmdBlocks(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	blocks, err := c.Blocks(s.ctx())
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(blocks)
	}
	if len(blocks) == 0 {
		putln(s.out(), "no Insigno blocks")
		return nil
	}
	tw := table(s.out())
	putln(tw, "ACCOUNT\tUPSTREAM\tSINCE\tUNTIL\tBY\tSOURCE\tREASON")
	for _, b := range blocks {
		until := "-"
		if b.Until != nil {
			until = fmtTime(*b.Until)
		}
		// A block repeated after a restore has no name until a copy of
		// the directory knows its account.
		putf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", cmp.Or(b.Account, b.Key), dash(b.Upstream), fmtTime(b.Created), until, dash(b.By), b.Source, dash(oneLine(b.Reason)))
	}
	return tw.Flush()
}

// oneLine keeps a reason on one table row.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func cmdUserBlock(s *session, args []string) error {
	account := args[0]
	if strings.TrimSpace(s.o.reason) == "" {
		return usagef("user block: --reason TEXT is required")
	}
	var until *time.Time
	if slices.Contains(s.set, "for") {
		if s.o.forDur <= 0 {
			return usagef("user block: --for must be positive")
		}
		u := s.app.now().Add(s.o.forDur).UTC()
		until = &u
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	what := "block " + account + " in every profile"
	if until != nil {
		what += " until " + fmtTime(*until)
	}
	if err := s.confirm(what); err != nil {
		return err
	}
	b, err := c.Block(s.ctx(), account, s.o.reason, until)
	if err != nil {
		return err
	}
	if b.Until != nil {
		putf(s.out(), "blocked %s until %s\n", b.Account, fmtTime(*b.Until))
	} else {
		putf(s.out(), "blocked %s\n", b.Account)
	}
	return nil
}

func cmdUserUnblock(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("remove the block of " + args[0]); err != nil {
		return err
	}
	if err := c.Unblock(s.ctx(), args[0]); err != nil {
		return err
	}
	putf(s.out(), "unblocked %s\n", args[0])
	return nil
}

// loadConfig reads the configuration the offline store commands work on.
// Before store init the key files do not exist yet, so withoutKey skips
// the checks of [store.key].
func (s *session) loadConfig(withoutKey bool) (*config.Config, error) {
	path, required := config.ResolvePath(s.o.config, os.LookupEnv)
	cfg, err := config.LoadFile(path, required)
	if err != nil {
		return nil, err
	}
	rep := (config.Validator{}).Validate(cfg)
	if withoutKey {
		rep.Errors = slices.DeleteFunc(rep.Errors, func(i config.Issue) bool { return strings.HasPrefix(i.Path, "store.key") })
	}
	if !rep.OK() {
		return nil, fmt.Errorf("configuration invalid:\n%s", rep.Error())
	}
	if !cfg.Store.Enabled() {
		return nil, errors.New("the configuration has no [store] dir: set it first")
	}
	return cfg, nil
}

// secretsDir checks --dir and creates it (0700) when missing.
func (s *session) secretsDir(cmd string) (string, error) {
	if s.o.dir == "" {
		return "", usagef("%s: --dir DIR is required (where the secret files are written)", cmd)
	}
	dir, err := filepath.Abs(s.o.dir)
	if err != nil {
		return "", err
	}
	if err := store.SecretsDir(dir); err != nil {
		return "", err
	}
	return dir, nil
}

// createSecret writes a new secret file (0600); an existing file is never
// replaced.
func createSecret(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the file the administrator names on the command line; never an existing one
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s exists; it is never overwritten", path)
	}
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if err := errors.Join(werr, f.Sync(), f.Close()); err != nil {
		_ = os.Remove(path) //nolint:errcheck // the incomplete file this command created
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// newHalves creates the text of the key half files.
func newHalfText() ([]byte, []byte, error) {
	text, err := store.NewHalf()
	if err != nil {
		return nil, nil, err
	}
	raw, err := store.ParseHalf(text)
	if err != nil {
		return nil, nil, err
	}
	return text, raw, nil
}

func cmdStoreInit(s *session, _ []string) error {
	dir, err := s.secretsDir("store init")
	if err != nil {
		return err
	}
	cfg, err := s.loadConfig(true)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(filepath.Join(cfg.Store.Dir, store.VaultFile)); err == nil {
		return fmt.Errorf("store init: %w", store.ErrExists)
	}
	p1, p2 := filepath.Join(dir, half1Name), filepath.Join(dir, half2Name)
	for _, p := range []string{p1, p2} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("store init: %s exists; it is never overwritten", p)
		}
	}
	if err := s.confirm("create the store in " + cfg.Store.Dir + " and the key halves in " + dir); err != nil {
		return err
	}
	t1, h1, err := newHalfText()
	if err != nil {
		return err
	}
	t2, h2, err := newHalfText()
	if err != nil {
		return err
	}
	defer wipe(t1, h1, t2, h2)
	var created []string
	undo := func() {
		for _, p := range created {
			_ = os.Remove(p) //nolint:errcheck // files this command created
		}
	}
	for _, f := range []struct {
		path string
		data []byte
	}{{p1, t1}, {p2, t2}} {
		if err := createSecret(f.path, f.data); err != nil {
			undo()
			return fmt.Errorf("store init: %w", err)
		}
		created = append(created, f.path)
	}
	if err := store.Init(cfg.Store.Dir, h1, h2); err != nil {
		undo()
		return fmt.Errorf("store init: %w", err)
	}
	out := s.out()
	putf(out, "created %s\ncreated %s\nstore created in %s\n", p1, p2, cfg.Store.Dir)
	putf(out, "\n[store.key]\nhalf1_file = %q\nhalf2_file = %q\n", p1, p2)
	putln(out, "\nSet these paths in the configuration before starting aldap.")
	putln(out, "Without both halves the store cannot be opened: keep a copy of each in a separate safe place.")
	return nil
}

// oldHalves reads the key halves of the configuration; a Keyholder half
// costs one release.
func oldHalves(ctx context.Context, cfg *config.Config) ([]byte, []byte, error) {
	half1, err := readHalfFile("store.key.half1_file", cfg.Store.Key.Half1File)
	if err != nil {
		return nil, nil, err
	}
	if cfg.Store.Key.Half2() == "file" {
		half2, err := readHalfFile("store.key.half2_file", cfg.Store.Key.Half2File)
		if err != nil {
			wipe(half1)
			return nil, nil, err
		}
		return half1, half2, nil
	}
	half2, err := fetchKeyholderHalf(ctx, cfg.Store.Key.Keyholder)
	if err != nil {
		wipe(half1)
		return nil, nil, err
	}
	return half1, half2, nil
}

func readHalfFile(key, path string) ([]byte, error) {
	v, _, err := secret.Default.Resolve(secret.Source{File: path})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	b := v.Bytes()
	v.Wipe()
	defer wipe(b)
	h, err := store.ParseHalf(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return h, nil
}

func fetchKeyholderHalf(ctx context.Context, k config.Keyholder) ([]byte, error) {
	v, _, err := secret.Default.Resolve(k.KeySource())
	if err != nil {
		return nil, fmt.Errorf("store.key.keyholder.key: %w", err)
	}
	raw := v.Bytes()
	v.Wipe()
	key, err := keyholder.ParseKey(raw)
	wipe(raw)
	if err != nil {
		return nil, fmt.Errorf("store.key.keyholder.key: %w", err)
	}
	defer wipe(key)
	fp, err := config.ParseFingerprint(k.Fingerprint)
	if err != nil {
		return nil, fmt.Errorf("store.key.keyholder.fingerprint: %w", err)
	}
	c, err := keyholder.New(keyholder.Config{URL: k.URL, ID: k.ID, Key: key, Fingerprint: fp, Timeout: k.Timeout.D()})
	if err != nil {
		return nil, fmt.Errorf("store.key.keyholder: %w", err)
	}
	text, err := c.Fetch(ctx)
	if err != nil {
		return nil, err
	}
	defer wipe(text)
	h, err := store.ParseHalf(text)
	if err != nil {
		return nil, errors.New("the Keyholder released a secret that is not a key half")
	}
	return h, nil
}

func cmdStoreRekey(s *session, _ []string) error {
	dir, err := s.secretsDir("store rekey")
	if err != nil {
		return err
	}
	cfg, err := s.loadConfig(false)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.Store.Dir)
	if errors.Is(err, store.ErrInUse) {
		return fmt.Errorf("store rekey: %w: stop aldap first", err)
	}
	if err != nil {
		return fmt.Errorf("store rekey: %w", err)
	}
	defer func() { _ = st.Close() }() //nolint:errcheck // nothing is written after Rekey
	keyholderHalf := cfg.Store.Key.Half2() != "file"
	stamp := s.app.now().UTC().Format("20060102T150405Z")
	p1, p2 := filepath.Join(dir, half1Name+"-"+stamp), filepath.Join(dir, half2Name+"-"+stamp)
	what := "re-key the store with a new first half"
	if !keyholderHalf {
		what = "re-key the store with two new halves"
	} else {
		what += " (the second half stays in the Keyholder; reading it uses one release)"
	}
	if err := s.confirm(what); err != nil {
		return err
	}
	oldH1, oldH2, err := oldHalves(s.ctx(), cfg)
	if err != nil {
		return fmt.Errorf("store rekey: %w", err)
	}
	defer wipe(oldH1, oldH2)
	t1, newH1, err := newHalfText()
	if err != nil {
		return err
	}
	defer wipe(t1, newH1)
	newH2, t2 := oldH2, []byte(nil)
	if !keyholderHalf {
		if t2, newH2, err = newHalfText(); err != nil {
			return err
		}
		defer wipe(t2, newH2)
	}
	if err := createSecret(p1, t1); err != nil {
		return fmt.Errorf("store rekey: %w", err)
	}
	created := []string{p1}
	if !keyholderHalf {
		if err := createSecret(p2, t2); err != nil {
			_ = os.Remove(p1) //nolint:errcheck // the file this command created
			return fmt.Errorf("store rekey: %w", err)
		}
		created = append(created, p2)
	}
	rekey := s.app.rekey
	if rekey == nil {
		rekey = (*store.Store).Rekey
	}
	rerr := rekey(st, oldH1, oldH2, newH1, newH2)
	if errors.Is(rerr, store.ErrKeyUnchanged) {
		for _, p := range created {
			_ = os.Remove(p) //nolint:errcheck // files this command created
		}
		return fmt.Errorf("store rekey: %w", rerr)
	}
	// From here on the new halves may be the only ones that open the store.
	return printRekeyed(s.out(), created, p1, p2, keyholderHalf, rerr)
}

// printRekeyed names the new half files and the [store.key] lines; rerr is
// the error of a re-key that may have changed the store.
func printRekeyed(out io.Writer, created []string, p1, p2 string, keyholderHalf bool, rerr error) error {
	for _, p := range created {
		putf(out, "created %s\n", p)
	}
	if rerr == nil {
		fmt.Fprint(out, "store re-keyed\n")
	}
	putf(out, "\n[store.key]\nhalf1_file = %q\n", p1)
	if !keyholderHalf {
		putf(out, "half2_file = %q\n", p2)
	}
	if rerr != nil {
		putln(out, "\nThe re-key did not finish: set these paths before starting aldap and keep the previous halves too\nuntil aldap starts; if the new halves are refused, start with the previous ones.")
		return fmt.Errorf("store rekey: %w", rerr)
	}
	putln(out, "\nSet these paths before starting aldap: the previous halves no longer open the store.")
	return nil
}

func cmdStoreKeyholderSlot(s *session, _ []string) error {
	dir, err := s.secretsDir("store keyholder-slot")
	if err != nil {
		return err
	}
	half2 := filepath.Join(dir, half2Name)
	if cfg, err := s.loadConfig(false); err == nil && cfg.Store.Key.Half2File != "" {
		half2 = cfg.Store.Key.Half2File
	}
	keyPath := filepath.Join(dir, keyholderKeyName)
	if _, err := os.Lstat(keyPath); err == nil {
		return fmt.Errorf("store keyholder-slot: %s exists; it is never overwritten", keyPath)
	}
	key := make([]byte, keyholder.MinKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	text := []byte(base64.StdEncoding.EncodeToString(key) + "\n")
	defer wipe(key, text)
	id, err := slotID()
	if err != nil {
		return err
	}
	if err := createSecret(keyPath, text); err != nil {
		return fmt.Errorf("store keyholder-slot: %w", err)
	}
	out := s.out()
	putf(out, "created %s\n\n", keyPath)
	putln(out, "Keyholder slot (n is the slot number):")
	putf(out, "KH_ID_n=%s\nKH_KEY_n_FILE=%s\nKH_SECRET_n_FILE=%s\n\n", id, keyPath, half2)
	putln(out, "aldap configuration, in place of half2_file:")
	putf(out, "[store.key.keyholder]\nurl = \"https://<keyholder host>:<port>/<path>\"\nid = %q\nkey_file = %q\nfingerprint = \"<SHA-256 of the Keyholder certificate>\"\n\n", id, keyPath)
	putln(out, "Then run aldapctl reload: it checks the Keyholder half against the store (one release).")
	putf(out, "Once the reload succeeds, remove %s from this host; keep a copy in a separate safe place.\n", half2)
	return nil
}

// slotID is a random slot id: letters and digits without meaning.
func slotID() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
	out := make([]byte, 0, keyholderIDLen)
	buf := make([]byte, 64)
	for len(out) < keyholderIDLen {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, c := range buf {
			// Rejection sampling keeps every character equally likely.
			if int(c) < 256/len(alphabet)*len(alphabet) && len(out) < keyholderIDLen {
				out = append(out, alphabet[int(c)%len(alphabet)])
			}
		}
	}
	return string(out), nil
}

// wipe zeroes key material.
func wipe(bs ...[]byte) {
	for _, b := range bs {
		clear(b)
	}
}
