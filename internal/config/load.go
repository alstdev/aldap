package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"

	"aldap/internal/secret"
)

// Sentinel errors, matched with errors.Is.
var (
	ErrUnknownKey    = errors.New("unknown configuration key")
	ErrDuplicateName = errors.New("duplicate name")
	ErrNoConfig      = errors.New("no configuration file")
)

// EnvConfigPath is the environment variable naming the configuration file.
const EnvConfigPath = "ALDAP_CONFIG"

// DefaultConfigPath is used when neither --config nor ALDAP_CONFIG is given.
const DefaultConfigPath = "/etc/aldap/aldap.toml"

// document is the TOML shape of one file: the scalar sections of Config plus
// the named tables kept as primitives so that per-name defaults can be applied
// before decoding them.
type document struct {
	Config
	Upstream map[string]toml.Primitive `toml:"upstream"`
	Profile  map[string]toml.Primitive `toml:"profile"`
}

// Loader reads configuration with injectable file system and environment
// accessors, so tests never touch the real ones.
type Loader struct {
	// ReadFile defaults to os.ReadFile for the configuration file and to
	// ReadInclude for the files it includes.
	ReadFile func(string) ([]byte, error)
	// Glob defaults to filepath.Glob.
	Glob func(string) ([]string, error)
	// Environ defaults to os.Environ.
	Environ func() []string
}

func (l Loader) readFile() func(string) ([]byte, error) {
	if l.ReadFile != nil {
		return l.ReadFile
	}
	return os.ReadFile
}

// MaxIncludeBytes bounds an included file, as the API bounds the body of a
// configuration.
const MaxIncludeBytes = 4 << 20

// ReadInclude reads a file named by server.include: a regular one of at
// most MaxIncludeBytes.
func ReadInclude(path string) ([]byte, error) { return secret.ReadRegular(path, MaxIncludeBytes) }

func (l Loader) readInclude() func(string) ([]byte, error) {
	if l.ReadFile != nil {
		return l.ReadFile
	}
	return ReadInclude
}

func (l Loader) glob() func(string) ([]string, error) {
	if l.Glob != nil {
		return l.Glob
	}
	return filepath.Glob
}

func (l Loader) environ() func() []string {
	if l.Environ != nil {
		return l.Environ
	}
	return os.Environ
}

// Load reads path (and its includes), overlays ALDAP_* environment variables,
// applies defaults and returns the configuration without validating it.
//
// When path is "" and required is false, a missing default file is not an
// error: the configuration then comes from the environment only (SPEC §3.3).
func (l Loader) Load(path string, required bool) (*Config, error) {
	cfg := Default()
	doc := &document{Config: *cfg}
	if path != "" {
		if err := l.loadFile(doc, path); err != nil {
			if !required && errors.Is(err, fs.ErrNotExist) {
				cfg = &doc.Config
				goto overlay
			}
			return nil, err
		}
	}
	cfg = &doc.Config
overlay:
	if err := applyEnv(cfg, l.environ()()); err != nil {
		return nil, err
	}
	finalize(cfg)
	return cfg, nil
}

// LoadFile is Load with the real file system and environment.
func LoadFile(path string, required bool) (*Config, error) {
	return Loader{}.Load(path, required)
}

// ResolvePath picks the configuration path: flag, then ALDAP_CONFIG, then the
// default. required reports whether the file must exist (true unless the
// default was chosen).
func ResolvePath(flag string, lookupEnv func(string) (string, bool)) (path string, required bool) {
	if flag != "" {
		return flag, true
	}
	if v, ok := lookupEnv(EnvConfigPath); ok && v != "" {
		return v, true
	}
	return DefaultConfigPath, false
}

func (l Loader) loadFile(doc *document, path string) error {
	data, err := l.readFile()(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if err := l.decode(doc, path, string(data)); err != nil {
		return err
	}
	doc.files = append(doc.files, path)
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	for _, pattern := range doc.Server.Include {
		given := pattern
		if !filepath.IsAbs(pattern) {
			pattern = filepath.Join(filepath.Dir(path), pattern)
		}
		pattern = filepath.Clean(pattern) // what is compared is what is read
		if !within(dir, pattern) {
			return fmt.Errorf("server.include %q: %w (%s)", given, ErrIncludeOutside, dir)
		}
		matches, err := l.glob()(pattern)
		if err != nil {
			return fmt.Errorf("server.include %q: %w", pattern, err)
		}
		sort.Strings(matches)
		for _, m := range matches {
			data, err := l.readInclude()(m)
			if err != nil {
				return fmt.Errorf("read %s: %w", m, err)
			}
			if err := checkIncludeScope(m, string(data)); err != nil {
				return err
			}
			if err := l.decode(doc, m, string(data)); err != nil {
				return err
			}
			doc.files = append(doc.files, m)
		}
	}
	return nil
}

// ErrIncludeOutside reports a pattern of server.include that names files
// outside of the directory of the configuration file.
var ErrIncludeOutside = errors.New("only files in the directory of the configuration file and below it can be included")

// within reports whether pattern names files below dir. The path is
// compared as written: a link inside of dir is the choice of whoever runs
// the server, and a call of the API creates none.
func within(dir, pattern string) bool {
	abs, err := filepath.Abs(pattern)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(dir, abs)
	return err == nil && rel != "." && filepath.IsLocal(rel)
}

func (l Loader) decode(doc *document, path, data string) error {
	doc.Upstream, doc.Profile = nil, nil
	md, err := toml.Decode(data, doc)
	if err != nil {
		return fmt.Errorf("%s: %w", path, sanitizeTOMLError(err))
	}
	for _, k := range md.Keys() {
		doc.setOrigin(strings.Join(k, "."), OriginFile)
	}
	for name, prim := range doc.Upstream {
		if _, dup := doc.Upstreams[name]; dup {
			return fmt.Errorf("%s: upstream.%s: %w", path, name, ErrDuplicateName)
		}
		u := DefaultUpstream()
		if err := md.PrimitiveDecode(prim, u); err != nil {
			return fmt.Errorf("%s: upstream.%s: %w", path, name, err)
		}
		doc.Upstreams[name] = u
	}
	for name, prim := range doc.Profile {
		if _, dup := doc.Profiles[name]; dup {
			return fmt.Errorf("%s: profile.%s: %w", path, name, ErrDuplicateName)
		}
		p := DefaultProfile()
		if err := md.PrimitiveDecode(prim, p); err != nil {
			return fmt.Errorf("%s: profile.%s: %w", path, name, err)
		}
		for _, key := range profileExplicitKeys {
			if md.IsDefined(append([]string{"profile", name}, strings.Split(key, ".")...)...) {
				p.markSet(key)
			}
		}
		for _, k := range md.Keys() {
			if len(k) > 2 && k[0] == "profile" && k[1] == name {
				p.setOrigin(strings.Join(k[2:], "."), OriginFile)
			}
		}
		doc.Profiles[name] = p
	}
	doc.Upstream, doc.Profile = nil, nil
	if und := md.Undecoded(); len(und) > 0 {
		keys := make([]string, 0, len(und))
		for _, k := range und {
			keys = append(keys, k.String())
		}
		return fmt.Errorf("%s: %w: %s", path, ErrUnknownKey, explainKeys(keys))
	}
	return nil
}

// removedKey is a key of a former version that means nothing any more, with
// what the person who still has it needs to know.
type removedKey struct{ table, key, why string }

var removedKeys = []removedKey{
	{"upstream", "id_attribute", "removed; take the key out. A person of a directory of kind = \"generic\" is known by the entryUUID of the entry, and the service account has to be able to read it"},
}

// explainKeys joins unknown keys and tells of the removed ones why.
func explainKeys(keys []string) string {
	out := strings.Join(keys, ", ")
	for _, r := range removedKeys {
		if slices.ContainsFunc(keys, func(k string) bool { return strings.HasPrefix(k, r.table+".") && strings.HasSuffix(k, "."+r.key) }) {
			out += " (" + r.key + ": " + r.why + ")"
		}
	}
	return out
}

// explainEnv is explainKeys for the name of an environment variable: "" for
// one that names no removed key.
func explainEnv(name string) string {
	for _, r := range removedKeys {
		if strings.HasPrefix(name, EnvPrefix+strings.ToUpper(r.table)+"_") && strings.HasSuffix(name, "_"+strings.ToUpper(r.key)) {
			return " (" + r.key + ": " + r.why + ")"
		}
	}
	return ""
}

// finalize applies the defaults that depend on other values or on array
// elements, which the TOML decoder cannot pre-populate.
func finalize(cfg *Config) {
	for _, p := range cfg.Profiles {
		finalizeProfile(cfg, p)
	}
	finalizeRest(cfg)
}

// finalizeProfile sets the defaults of one profile that depend on the
// rest of the configuration.
func finalizeProfile(cfg *Config, p *Profile) {
	{
		if cfg.Server.Mode == "standalone" && p.Mode == "proxy" {
			// A profile of the own directory checks own passwords against
			// the copy in memory (SPEC §25.7); explicit other values are
			// refused by validateStandalone.
			if !p.IsSet("auth") {
				p.Auth = "local"
			}
			if !p.IsSet("cache.mode") {
				p.Cache.Mode = "replica"
			}
			if p.Filter == "" {
				p.Filter = DefaultOwnFilter
			}
			// uid is the login: unique in the directory, unlike cn.
			if !p.IsSet("rdn_attr") {
				p.RDNAttr = "uid"
			}
		}
		if p.Filter == "" && p.Mode != "mock" {
			if u, ok := cfg.Upstreams[p.Upstream]; ok && u.Kind == "ad" {
				p.Filter = DefaultADFilter
				if p.IncludeDisabled {
					// The default filter leaves out the disabled accounts the
					// profile asks for (SPEC §32.3).
					p.Filter = DefaultADPersonFilter
				}
			}
		}
		for name, g := range p.Groups {
			if g.ObjectClass == "" {
				g.ObjectClass = DefaultGroup().ObjectClass
				p.Groups[name] = g
			}
		}
	}
}

// finalizeRest sets the defaults outside the profiles.
func finalizeRest(cfg *Config) {
	if cfg.Store.Enabled() && cfg.origins["events.stdout.enabled"] == "" {
		// The store keeps the events: the log of the container holds no
		// names of people and no addresses (SPEC §47.6).
		cfg.Events.Stdout.Enabled = false
	}
	for i := range cfg.Events.Webhooks {
		w, def := &cfg.Events.Webhooks[i], DefaultWebhook()
		setInt(&w.BatchSize, def.BatchSize)
		setDur(&w.BatchInterval, def.BatchInterval)
		setDur(&w.Timeout, def.Timeout)
		setInt(&w.Retry.Max, def.Retry.Max)
		setDur(&w.Retry.Backoff, def.Retry.Backoff)
		setDur(&w.Retry.MaxBackoff, def.Retry.MaxBackoff)
		setInt(&w.QueueSize, def.QueueSize)
		setStr(&w.OnOverflow, def.OnOverflow)
	}
	for i := range cfg.Notify.Channels {
		c, def := &cfg.Notify.Channels[i], DefaultChannel()
		if len(c.Events) == 0 {
			c.Events = def.Events
		}
		setStr(&c.MinLevel, def.MinLevel)
		setStr(&c.ParseMode, def.ParseMode)
		setStr(&c.APIBase, def.APIBase)
		setInt(&c.SMTPPort, def.SMTPPort)
		setStr(&c.TLSMode, def.TLSMode)
		setStr(&c.Method, def.Method)
		setDur(&c.Timeout, def.Timeout)
		setInt(&c.Retry.Max, def.Retry.Max)
		setDur(&c.Retry.Backoff, def.Retry.Backoff)
		setDur(&c.Retry.MaxBackoff, def.Retry.MaxBackoff)
	}
}

func setInt(dst *int, v int) {
	if *dst == 0 {
		*dst = v
	}
}

func setDur(dst *Duration, v Duration) {
	if *dst == 0 {
		*dst = v
	}
}

func setStr(dst *string, v string) {
	if *dst == "" {
		*dst = v
	}
}

// ErrIncludeScope reports an included file that defines more than
// upstream/profile tables.
var ErrIncludeScope = errors.New("an included file may define only [upstream.<name>] and [profile.<name>] tables")

// checkIncludeScope refuses an included file that redefines global
// sections (SPEC §3.4: include is for profiles and upstreams in separate
// files): a delegated conf.d must not be able to switch rate limiting off,
// enable the API with its own token or change the log level.
//
// The pattern may name a file that is no configuration, for example a
// secret, so the error quotes nothing of the file but the names of the
// sections every configuration has.
func checkIncludeScope(path, data string) error {
	var top map[string]any
	if _, err := toml.Decode(data, &top); err != nil {
		var pe toml.ParseError
		if errors.As(err, &pe) {
			return fmt.Errorf("%s: line %d: %w", path, pe.Position.Line, errIncludeTOML)
		}
		return fmt.Errorf("%s: %w", path, errIncludeTOML)
	}
	for k := range top {
		if k == "upstream" || k == "profile" {
			continue
		}
		if slices.Contains(sectionNames(), k) {
			return fmt.Errorf("%s: %w: found [%s]", path, ErrIncludeScope, k)
		}
		return fmt.Errorf("%s: %w", path, ErrIncludeScope)
	}
	return nil
}

var errIncludeTOML = errors.New("the included file is not valid TOML")

// sectionNames are the names of the tables of a configuration.
func sectionNames() []string {
	t := reflect.TypeFor[Config]()
	out := make([]string, 0, t.NumField())
	for i := range t.NumField() {
		if name, _, _ := strings.Cut(t.Field(i).Tag.Get("toml"), ","); name != "" && name != "-" {
			out = append(out, name)
		}
	}
	return out
}

// sanitizeTOMLError keeps a TOML syntax error useful (line, last key, the
// kind of problem) but drops the quoted input the decoder echoes: an
// unquoted bind_password = hunter would otherwise print the password in
// aldap check, the daemon log and the PUT /v1/config answer.
func sanitizeTOMLError(err error) error {
	var pe toml.ParseError
	if !errors.As(err, &pe) {
		return err
	}
	msg := tomlQuoted.ReplaceAllString(pe.Message, `"…"`)
	if pe.LastKey != "" {
		return fmt.Errorf("line %d (key %s): %s", pe.Position.Line, pe.LastKey, msg)
	}
	return fmt.Errorf("line %d: %s", pe.Position.Line, msg)
}

var tomlQuoted = regexp.MustCompile(`"[^"]*"`)
