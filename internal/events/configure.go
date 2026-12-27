package events

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// ConfigureOptions supply what [events] needs from the process.
type ConfigureOptions struct {
	// Stdout receives the stdout sink (default os.Stdout).
	Stdout io.Writer
	// Secrets resolves webhook HMAC keys.
	Secrets secret.Resolver
	// UserAgent is sent by webhook sinks.
	UserAgent string
	// Logger receives warnings about secret files (nil: discarded).
	Logger *slog.Logger
	// FileDays is the term of [events.file] (FileSink.KeepDays); nil: the
	// files go by their size alone.
	FileDays func() int
}

// maxSaltFile bounds the file of the salt.
const maxSaltFile = 64 << 10

// BusFromConfig builds a bus with the filters and hashing of cfg; the
// sinks are attached by Configure. The salt comes from salt_file or, when
// unset, is random for the process (hashes then differ between restarts).
func BusFromConfig(cfg config.Events, o Options) (*Bus, error) {
	b := NewBus(o)
	ru, err := b.rulesOf(cfg)
	if err != nil {
		return nil, err
	}
	b.rules.Store(ru)
	b.resize(cfg.BufferSize)
	return b, nil
}

// rulesOf makes the filters and the hashing of cfg. A random salt stays
// the same while the process runs.
func (b *Bus) rulesOf(cfg config.Events) (*rules, error) {
	ru := &rules{include: set(cfg.Include), exclude: set(cfg.Exclude), hash: cfg.HashAccounts}
	switch cur := b.rules.Load(); {
	case !cfg.HashAccounts:
	case cfg.SaltFile != "":
		salt, err := secret.ReadRegular(cfg.SaltFile, maxSaltFile)
		if err != nil {
			return nil, fmt.Errorf("events.salt_file: %w", err)
		}
		ru.salt = salt
	case cur.hash && cur.random:
		ru.salt, ru.random = cur.salt, true
	default:
		ru.salt, ru.random = make([]byte, 32), true
		if _, err := rand.Read(ru.salt); err != nil {
			return nil, fmt.Errorf("events: salt: %w", err)
		}
		b.log.Warn("events.hash_accounts without salt_file: account hashes change at every restart")
	}
	return ru, nil
}

// Settings are [events] of a configuration read and checked, its sinks
// made: Apply puts them in force, Discard gives them up.
type Settings struct {
	cfg   config.Events
	rules *rules
	sinks []SinkSpec
	file  *FileSink
	used  bool
}

// Prepare reads what cfg names and makes its sinks. The bus goes on as it
// is; the settings need Apply or Discard.
func (b *Bus) Prepare(cfg config.Events, o ConfigureOptions) (*Settings, error) {
	ru, err := b.rulesOf(cfg)
	if err != nil {
		return nil, err
	}
	specs, file, err := buildSinks(cfg, o, b.File())
	if err != nil {
		return nil, err
	}
	return &Settings{cfg: cfg, rules: ru, sinks: specs, file: file}, nil
}

// Apply puts s in force: the filters, the hashing of accounts, the size
// of the buffer and the sinks, which replace the previous ones (SetSinks).
func (b *Bus) Apply(s *Settings) {
	if s.used {
		return
	}
	s.used = true
	b.rules.Store(s.rules)
	b.resize(s.cfg.BufferSize)
	if s.file != nil {
		s.file.follow(s.cfg.File.MaxSizeMB, s.cfg.File.MaxFiles, s.cfg.File.Compress)
	}
	b.SetSinks(s.sinks)
}

// Discard closes the sinks of settings that were not applied.
func (s *Settings) Discard() {
	if s == nil || s.used {
		return
	}
	s.used = true
	for _, sp := range s.sinks {
		closeQuietly(sp.Sink)
	}
}

// Configure is Prepare and Apply. Nothing changes on an error.
func (b *Bus) Configure(cfg config.Events, o ConfigureOptions) error {
	s, err := b.Prepare(cfg, o)
	if err != nil {
		return err
	}
	b.Apply(s)
	return nil
}

// File is the sink of [events.file]; nil without one.
func (b *Bus) File() *FileSink {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.sinks {
		if f, ok := r.sink.(*FileSink); ok {
			return f
		}
	}
	return nil
}

// CheckFile refuses a file that exists, is not empty and does not start
// with an event of ALDAP: the console names only a file of events or a
// new one. A file that does not exist is fine.
func CheckFile(path string) error {
	fi, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil
	case err != nil:
		return fmt.Errorf("events: %w", err)
	case !fi.Mode().IsRegular():
		return fmt.Errorf("events: %s: not a regular file", path)
	case fi.Size() == 0:
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: the file of events of the configuration; its kind is checked above
	if err != nil {
		return fmt.Errorf("events: open %s: %w", path, err)
	}
	defer closeQuietly(f)
	want := `{"schema":"` + SchemaID + `"`
	head := make([]byte, len(want))
	if _, err := io.ReadFull(f, head); err != nil || string(head) != want {
		return fmt.Errorf("events: %s: the file exists and is not a file of events", path)
	}
	return nil
}

// buildSinks makes the sinks of cfg; cur is the sink of the file now, which
// stays when the file does: two would write two chains into it.
func buildSinks(cfg config.Events, o ConfigureOptions, cur *FileSink) (specs []SinkSpec, file *FileSink, err error) {
	if cfg.File.Enabled {
		if cur != nil && filepath.Clean(cur.Path) == filepath.Clean(cfg.File.Path) {
			file = cur
			file.use()
		} else if file, err = NewFileSink(cfg.File.Path, cfg.File.MaxSizeMB, cfg.File.MaxFiles, cfg.File.Compress); err != nil {
			return nil, nil, err
		}
		file.KeepDays(o.FileDays)
	}
	specs, err = sinksOf(cfg, o, file)
	if err != nil && file != nil {
		closeQuietly(file)
	}
	return specs, file, err
}

func sinksOf(cfg config.Events, o ConfigureOptions, file *FileSink) ([]SinkSpec, error) {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	var specs []SinkSpec
	if cfg.Stdout.Enabled {
		specs = append(specs, SinkSpec{Sink: &WriterSink{W: o.Stdout}, Options: SinkOptions{Name: "stdout", QueueSize: 10000, BatchSize: 256}})
	}
	if file != nil {
		specs = append(specs, SinkSpec{Sink: file, Options: SinkOptions{Name: "file", QueueSize: 10000, BatchSize: 256}})
	}
	if cfg.Syslog.Enabled {
		ss, err := newSyslog(cfg.Syslog)
		if err != nil {
			return nil, err
		}
		specs = append(specs, SinkSpec{Sink: ss, Options: SinkOptions{Name: "syslog", QueueSize: 10000, BatchSize: 64, Remote: true}})
	}
	for i, w := range cfg.Webhooks {
		name := w.Name
		if name == "" {
			name = fmt.Sprintf("webhook[%d]", i)
		}
		var key []byte
		if src := w.HMACSecretSource(); src.IsSet() {
			v, _, err := o.Secrets.Resolve(src)
			if err != nil {
				return nil, fmt.Errorf("events.webhook %s: hmac_secret: %w", name, err)
			}
			key = v.Bytes()
		}
		headers, warns, err := config.LoadHeaders(o.Secrets, w.Headers, w.HeadersFile)
		for _, wn := range warns {
			if o.Logger != nil {
				o.Logger.Warn("events.webhook: headers_file", "sink", name, "warning", wn.Msg)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("events.webhook %s: %w", name, err)
		}
		ws, err := NewWebhookSink(WebhookOptions{URL: w.URL, Headers: headers, Key: key, Timeout: w.Timeout.D(),
			Retries: w.Retry.Max, Backoff: w.Retry.Backoff.D(), MaxBackoff: w.Retry.MaxBackoff.D(), TLSCAFile: w.TLSCAFile, UserAgent: o.UserAgent})
		if err != nil {
			return nil, fmt.Errorf("events.webhook %s: %w", name, err)
		}
		batch := w.BatchSize
		if batch <= 0 {
			batch = 100
		}
		interval := w.BatchInterval.D()
		if interval <= 0 {
			interval = 2 * time.Second
		}
		specs = append(specs, SinkSpec{Sink: ws, Options: SinkOptions{Name: name, Kinds: w.Events, QueueSize: w.QueueSize,
			OnOverflow: w.OnOverflow, BatchSize: batch, BatchInterval: interval, Remote: true}})
	}
	return specs, nil
}
