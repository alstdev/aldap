// Package diag builds the diagnostic bundle of ALDAP: the configuration
// without secrets, the last events, the versions, the health, the
// upstream servers, the profiles and the metrics, packed into a gzip tar
// archive (SPEC §7, §33.3). aldapctl bundle reads the parts through the
// API; the admin console asks the core, which reads them in the process.
// Either way every secret key is masked here, a second line of defense
// after the masking of the core.
package diag

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/BurntSushi/toml"

	"aldap/internal/config"
	"aldap/internal/secret"
)

// Format names the layout of the bundle.
const Format = "aldap-bundle.v1"

// MaxEvents bounds the events of a bundle (GET /v1/events serves at most
// 10000).
const MaxEvents = 10000

// FileName is the name of a downloaded bundle.
const FileName = "aldap-bundle.tgz"

// Transports of a bundle: how its parts were read.
const (
	TransportIPC     = "ipc"
	TransportTCP     = "tcp"
	TransportConsole = "console"
)

// PersonFields are the fields of the data of an event that name an
// account: the bundle names the person of each value that denotes one.
var PersonFields = []string{"account", "target", "user", "by", "other_account", "unknown_account", "accounts"}

// genericKeys are names of inline secrets that other data uses for
// non-secret values (the key of a lock event): they are secret only in
// the table that declares them (keyholder.key).
var genericKeys = map[string]bool{"key": true}

// secretKeys are the TOML keys of inline secrets in the configuration
// (fields of type secret.Inline), collected from the config types so a new
// secret key is redacted without a list to keep in sync. A generic name
// is recorded with its table: "keyholder.key".
var secretKeys = sync.OnceValue(func() map[string]bool {
	keys := map[string]bool{}
	seen := map[reflect.Type]bool{}
	inline := reflect.TypeFor[secret.Inline]()
	var walk func(t reflect.Type, table string)
	walk = func(t reflect.Type, table string) {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice || t.Kind() == reflect.Map || t.Kind() == reflect.Array {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct || seen[t] {
			return
		}
		seen[t] = true
		for i := range t.NumField() {
			f := t.Field(i)
			name, _, _ := strings.Cut(f.Tag.Get("toml"), ",")
			if f.Type == inline {
				switch {
				case name == "" || name == "-":
				case genericKeys[name]:
					keys[table+"."+name] = true
				default:
					keys[name] = true
				}
				continue
			}
			walk(f.Type, name)
		}
	}
	walk(reflect.TypeFor[config.Config](), "")
	walk(reflect.TypeFor[config.Upstream](), "upstream")
	walk(reflect.TypeFor[config.Profile](), "profile")
	return keys
})

// IsSecretKey reports a key whose value must not leave the host: inline
// secrets, anything with "password" (hashes included) and *_secret /
// *_token; *_file and *_env name where a secret lives, not the secret.
func IsSecretKey(k string) bool {
	l := strings.ToLower(k)
	if strings.HasSuffix(l, "_file") || strings.HasSuffix(l, "_env") {
		return false
	}
	return secretKeys()[l] || strings.Contains(l, "password") || strings.HasSuffix(l, "_secret") || strings.HasSuffix(l, "_token")
}

// maskAll replaces every string value of a table (webhook headers may carry
// credentials such as Authorization).
func maskAll(m map[string]any) {
	for k, v := range m {
		if s, ok := v.(string); ok && s != "" {
			m[k] = secret.Redacted
		}
	}
}

// redactValue masks secret keys in a decoded TOML/JSON tree. Values that
// are already empty or masked stay as they are.
func redactValue(v any) any { return redactIn(v, "") }

// redactIn masks the secret keys of v, the value of the table named table.
func redactIn(v any, table string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if h, ok := val.(map[string]any); ok && strings.EqualFold(k, "headers") {
				maskAll(h)
				continue
			}
			if s, ok := val.(string); ok && (IsSecretKey(k) || secretKeys()[strings.ToLower(table+"."+k)]) {
				if s != "" && s != secret.Redacted {
					x[k] = secret.Redacted
				}
				continue
			}
			x[k] = redactIn(val, k)
		}
	case []map[string]any:
		for _, m := range x {
			redactIn(m, table)
		}
	case []any:
		for i := range x {
			x[i] = redactIn(x[i], table)
		}
	}
	return v
}

// RedactTOML re-encodes a configuration with every secret key masked and
// the links that may carry a token cut to their scheme and host. A
// configuration that does not parse is not included at all.
func RedactTOML(text string) ([]byte, error) {
	var tree map[string]any
	if _, err := toml.Decode(text, &tree); err != nil {
		return nil, fmt.Errorf("configuration left out: it does not parse: %w", err)
	}
	redactValue(tree)
	config.HideLinks("", tree)
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(tree); err != nil {
		return nil, fmt.Errorf("configuration left out: %w", err)
	}
	return b.Bytes(), nil
}

// RedactJSON masks secret keys in one JSON document.
func RedactJSON(raw []byte) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	return json.Marshal(redactValue(v))
}

// Scrub removes a token from a part, whatever put it there.
func Scrub(data []byte, token string) []byte {
	if token == "" || !bytes.Contains(data, []byte(token)) {
		return data
	}
	return bytes.ReplaceAll(data, []byte(token), []byte(secret.Redacted))
}

// File is one member of the archive.
type File struct {
	Name string
	Data []byte
}

// Manifest describes a bundle: Aldapctl is the version of the CLI that
// wrote it, Aldap the version of the core that did; Errors name the
// parts left out and why.
type Manifest struct {
	Format    string            `json:"format"`
	Created   string            `json:"created"`
	Aldapctl  string            `json:"aldapctl,omitempty"`
	Aldap     string            `json:"aldap,omitempty"`
	Transport string            `json:"transport"`
	Files     []string          `json:"files"`
	Errors    map[string]string `json:"errors,omitempty"`
}

// Write packs the files and the manifest into a gzip tar archive; token,
// when set, is removed from every part.
func Write(files []File, man Manifest, token string, now time.Time) ([]byte, error) {
	files = append([]File(nil), files...)
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	man.Files = nil
	for _, f := range files {
		man.Files = append(man.Files, f.Name)
	}
	mb, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		return nil, err
	}
	all := append([]File{{"manifest.json", append(mb, '\n')}}, files...)
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, f := range all {
		data := Scrub(f.Data, token)
		hdr := &tar.Header{Name: "aldap-bundle/" + f.Name, Mode: 0o600, Size: int64(len(data)), ModTime: now, Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := tw.WriteHeader(hdr); err != nil {
			return nil, err
		}
		if _, err := tw.Write(data); err != nil {
			return nil, err
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Names returns the distinct values of the PersonFields of the data of
// events, in the order seen: the names the bundle holds.
func Names(data []map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v any) {
		s, ok := v.(string)
		if !ok {
			return
		}
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, d := range data {
		for _, f := range PersonFields {
			switch v := d[f].(type) {
			case []any:
				for _, x := range v {
					add(x)
				}
			case []string:
				for _, x := range v {
					add(x)
				}
			default:
				add(v)
			}
		}
	}
	return out
}
