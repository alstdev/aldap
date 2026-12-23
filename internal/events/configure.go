package events

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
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
		salt, err := readSalt(cfg.SaltFile)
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

// readSalt reads the file of the salt: a regular file of at most
// maxSaltFile bytes.
func readSalt(file string) ([]byte, error) {
	fi, err := os.Stat(file)
	switch {
	case err != nil:
		return nil, err
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%s: not a regular file", file)
	case fi.Size() > maxSaltFile:
		return nil, fmt.Errorf("%s: larger than %d bytes", file, maxSaltFile)
	}
	return os.ReadFile(file)
}

// Configure applies cfg to the bus: the filters, the hashing of accounts,
// the size of the buffer and the sinks, which replace the previous ones.
// Nothing changes on an error.
func (b *Bus) Configure(cfg config.Events, o ConfigureOptions) error {
	ru, err := b.rulesOf(cfg)
	if err != nil {
		return err
	}
	specs, err := buildSinks(cfg, o)
	if err != nil {
		return err
	}
	b.rules.Store(ru)
	b.resize(cfg.BufferSize)
	b.SetSinks(specs)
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
	f, err := os.Open(path)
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

func buildSinks(cfg config.Events, o ConfigureOptions) ([]SinkSpec, error) {
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	var specs []SinkSpec
	if cfg.Stdout.Enabled {
		specs = append(specs, SinkSpec{Sink: &WriterSink{W: o.Stdout}, Options: SinkOptions{Name: "stdout", QueueSize: 10000, BatchSize: 256}})
	}
	if cfg.File.Enabled {
		fs, err := NewFileSink(cfg.File.Path, cfg.File.MaxSizeMB, cfg.File.MaxFiles, cfg.File.Compress)
		if err != nil {
			return nil, err
		}
		specs = append(specs, SinkSpec{Sink: fs, Options: SinkOptions{Name: "file", QueueSize: 10000, BatchSize: 256}})
	}
	if cfg.Syslog.Enabled {
		ss, err := NewSyslogSink(cfg.Syslog.Network, cfg.Syslog.Address, cfg.Syslog.Facility)
		if err != nil {
			return nil, err
		}
		specs = append(specs, SinkSpec{Sink: ss, Options: SinkOptions{Name: "syslog", QueueSize: 10000, BatchSize: 64}})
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
			OnOverflow: w.OnOverflow, BatchSize: batch, BatchInterval: interval}})
	}
	return specs, nil
}
