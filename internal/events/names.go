package events

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"aldap/internal/ldapfilter"
)

// This file: the names of people in the data of a record with
// events.hash_accounts. The envelope field account becomes account_hash;
// a name in data becomes the same hash in its place, and a value of a DN,
// a filter or an address of the API is masked. The names that stay are
// those of the administrators and tokens who did something (by), of
// applications, units of the server and settings.

// masked takes the place of a value of a DN or of a filter.
const masked = "?"

// plainTargets are the actions of admin_action whose target names no
// person. A target of another action, and of an unknown one, counts as a
// name; a new action whose target is none belongs here.
var plainTargets = []string{"transition_set", "transition_reset", "settings_change", "sync_approve", "sync_reject", "dir_bulk", "dir_import",
	"dir_capture_set", "dir_capture_reset", "notice_draft", "request_register", "request_close", "copy_form", "copy_download",
	"deletion_confirm", "breach_create", "breach_update", "breach_close", "register_export", "backup_mark", "upstream_check", "lockdown_on",
	"lockdown_off", "sync_start", "baseline_learn", "app_test", "app_create", "app_update", "app_edit", "app_delete", "app_password",
	"notice_close", "breached_update", "config_view", "draft_review", "config_reload", "store_backup", "store_unlock", "record_start",
	"record_stop", "record_download", "record_replay", "diagnostics_download", "log_verify"}

// hideNames replaces the names of people in r.
func hideNames(r *Record, salt []byte) {
	hash := func(name string) string {
		if name == "" {
			return ""
		}
		return HashAccount(salt, name)
	}
	text := func(k string) string {
		s, _ := r.Data[k].(string) //nolint:errcheck // "" for another type
		return s
	}
	own := []string{r.Account, text("account")}
	if r.Account != "" {
		r.AccountHash, r.Account = hash(r.Account), ""
	}
	for k, v := range r.Data {
		switch k {
		case "account":
			r.Data[k] = hash(text(k))
		case "key":
			if text("target") == "account" {
				r.Data[k] = hash(text(k))
			}
		case "upstream_dn":
			delete(r.Data, k) // the DN of the account, whose hash the record has
		case "target":
			if namesPerson(r.Event, r.Data) {
				r.Data[k] = hideTarget(text(k), hash)
			}
		case "by":
			// A person who acts for themselves is not an administrator.
			if by := text(k); by != "" && slices.ContainsFunc(own, func(n string) bool { return strings.EqualFold(n, by) }) {
				r.Data[k] = hash(by)
			}
		case "path":
			r.Data[k] = hidePath(text(k), hash)
		case "base", "filter", "filter_norm", "observed":
			r.Data[k] = maskText(text(k))
		case "added", "removed", "denied_terms":
			if list, ok := v.([]string); ok {
				out := make([]string, len(list))
				for i, s := range list {
					out[i] = maskText(s)
				}
				r.Data[k] = out
			}
		}
	}
}

// namesPerson reports whether data.target of a record may name a person.
func namesPerson(kind string, data map[string]any) bool {
	switch kind {
	case AdminAction, AdminDenied:
		a, _ := data["action"].(string) //nolint:errcheck // "" is an unknown action
		if t, ok := data["target"].(string); ok && strings.HasPrefix(a, "dir_") && !strings.Contains(t, "=") {
			return false // a field of the own directory: its entries are DNs
		}
		return !slices.Contains(plainTargets, a)
	case DirChanged:
		return data["kind"] == "user"
	}
	return false
}

// hideTarget hides the name in the target of an action: a DN is masked, a
// name hashed; ip:<address> and version <n> name nobody.
func hideTarget(s string, hash func(string) string) string {
	const account = "account:"
	switch {
	case strings.HasPrefix(s, "ip:"), strings.HasPrefix(s, "version "):
		return s
	case strings.HasPrefix(s, account):
		return account + hash(strings.TrimPrefix(s, account))
	case strings.Contains(s, "="):
		return maskText(s)
	}
	return hash(s)
}

// namedPath matches the addresses of the API that name an account.
var namedPath = regexp.MustCompile(`^(/v1/(?:users|blocks|drafts|admins|locks/account|privacy/planned)/)([^/]+)(.*)$`)

// hidePath hashes the account an address of the API names.
func hidePath(p string, hash func(string) string) string {
	m := namedPath.FindStringSubmatch(p)
	if m == nil {
		return p
	}
	name := m[2]
	if s, err := url.PathUnescape(name); err == nil {
		name = s
	}
	return m[1] + hash(name) + m[3]
}

// filterTerm matches a comparison of a filter.
var filterTerm = regexp.MustCompile(`\(([^()=~<>]+)(=|~=|>=|<=)([^()]*)\)`)

// maskText masks the values of a filter or of a DN; another text stays.
func maskText(s string) string {
	switch {
	case strings.Contains(s, "("):
		return filterTerm.ReplaceAllStringFunc(s, func(term string) string {
			m := filterTerm.FindStringSubmatch(term)
			if m[3] == "*" || strings.EqualFold(m[1], "objectClass") {
				return term
			}
			return "(" + m[1] + m[2] + masked + ")"
		})
	case strings.Contains(s, "="):
		return maskDN(s)
	}
	return s
}

// placeAttrs are the attributes of a DN that name a place in the tree.
var placeAttrs = []string{"dc", "ou", "o", "c", "l", "st"}

// maskDN keeps the place of an entry in the tree and masks its name; what
// is not a DN goes whole.
func maskDN(s string) string {
	dn, err := ldapfilter.ParseDN(s)
	if err != nil {
		return masked
	}
	for i := range dn.RDNs {
		for j := range dn.RDNs[i].AVAs {
			if a := &dn.RDNs[i].AVAs[j]; !slices.Contains(placeAttrs, strings.ToLower(a.Type)) {
				a.Value, a.Hex = masked, false
			}
		}
	}
	return dn.String()
}
