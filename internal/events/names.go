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
	"dir_capture_set", "dir_capture_reset", "notice_draft", "unread_export", "request_register", "request_close", "copy_form", "copy_download",
	"deletion_confirm", "breach_create", "breach_update", "breach_close", "register_export", "backup_mark", "upstream_check", "lockdown_on",
	"lockdown_off", "sync_start", "baseline_learn", "app_test", "app_create", "app_update", "app_edit", "app_delete", "app_password",
	"notice_close", "notice_reset", "breached_update", "config_view", "draft_review", "config_reload", "store_backup", "store_unlock",
	"record_start", "record_stop", "record_download", "record_replay", "diagnostics_download", "log_verify"}

// hideNames replaces the names of people in r.
func hideNames(r *Record, salt []byte) {
	hash := func(name string) string {
		if name == "" {
			return ""
		}
		return HashAccount(salt, name)
	}
	own := []string{r.Account, dataText(r, "account")}
	if r.Account != "" {
		r.AccountHash, r.Account = hash(r.Account), ""
	}
	hideData(r, hash, func(by string) bool {
		return slices.ContainsFunc(own, func(n string) bool { return strings.EqualFold(n, by) })
	})
}

// dataText is a text of data; "" for another value.
func dataText(r *Record, k string) string {
	s, _ := r.Data[k].(string) //nolint:errcheck // "" for another type
	return s
}

// subjectName is the name of the person the event r, no sign-in, is about.
func subjectName(r *Record) string {
	if r.Account != "" {
		return r.Account
	}
	if names := People(r); len(names) > 0 {
		return names[0]
	}
	return ""
}

// nameData are the fields of data that may name a person.
var nameData = []string{"account", "key", "upstream_dn", "target", "by", "path", "base", "filter", "filter_norm", "observed", "added", "removed", "denied_terms"}

// MayName reports a field of data that may name a person.
func MayName(field string) bool { return slices.Contains(nameData, field) }

// TakeNames takes the names of a person out of the record: with about the
// person is the one it is about, and what names them goes or is masked;
// else only their name as the one who acted goes. own reports a name of the
// person, or its hash.
func TakeNames(r *Record, own func(name string) bool, about bool) {
	if by := dataText(r, "by"); by != "" && own(by) {
		delete(r.Data, "by")
	}
	if !about {
		return
	}
	r.Account, r.AccountHash, r.Subject = "", "", ""
	hideData(r, func(string) string { return "" }, func(string) bool { return false })
	for _, k := range nameData {
		if v, ok := r.Data[k].(string); ok && (v == "" || k == "target" && v == accountTarget) {
			delete(r.Data, k)
		}
	}
}

// hideData puts hash of a name in the place of the names of people in data
// and masks the other values that may name one; own reports that the one who
// acted is the person the record is about.
func hideData(r *Record, hash func(string) string, own func(by string) bool) {
	text := func(k string) string { return dataText(r, k) }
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
			if by := text(k); by != "" && own(by) {
				r.Data[k] = hash(by)
			}
		case "path":
			r.Data[k] = hidePath(text(k), hash)
		case "base":
			r.Data[k] = maskDN(text(k))
		case "filter", "filter_norm":
			r.Data[k] = maskFilter(text(k))
		case "observed":
			r.Data[k] = hideObserved(text("reason"), text(k))
		case "added", "removed":
			r.Data[k] = maskList(v, maskDN)
		case "denied_terms":
			r.Data[k] = maskList(v, maskFilter)
		}
	}
}

// People returns the names in the data of a record that may denote only a
// person, as hideNames finds them: a name, or its hash with
// events.hash_accounts.
func People(r *Record) []string {
	text := func(k string) string { return dataText(r, k) }
	names := []string{text("account")}
	if text("target") == "account" {
		names = append(names, text("key"))
	}
	if t := text("target"); namesPerson(r.Event, r.Data) && !strings.HasPrefix(t, "ip:") && !strings.HasPrefix(t, "version ") {
		names = append(names, strings.TrimPrefix(t, accountTarget))
	}
	if m := namedPath.FindStringSubmatch(text("path")); m != nil {
		if s, err := url.PathUnescape(m[2]); err == nil {
			names = append(names, s)
		}
	}
	return slices.DeleteFunc(names, func(n string) bool { return strings.TrimSpace(n) == "" })
}

// maskList masks each text of a list; another value stays.
func maskList(v any, mask func(string) string) any {
	switch list := v.(type) {
	case []string:
		out := make([]string, len(list))
		for i, s := range list {
			out[i] = mask(s)
		}
		return out
	case []any: // as a record of the store has it
		out := slices.Clone(list)
		for i, e := range out {
			if s, ok := e.(string); ok {
				out[i] = mask(s)
			}
		}
		return out
	}
	return v
}

// hideObserved masks what an anomaly observed: by its reason, a DN or a
// filter; the others name an address, a fingerprint, attributes or a rate.
func hideObserved(reason, s string) string {
	switch reason {
	case anomalyBase:
		return maskDN(s)
	case anomalyFilter:
		return maskFilter(s)
	}
	return s
}

// The reasons of an anomaly whose data.observed may name a person
// (internal/ids).
const (
	anomalyBase   = "new_base"
	anomalyFilter = "new_filter"
)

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

// accountTarget begins the target of an action on a lock of an account.
const accountTarget = "account:"

// hideTarget hides the name in the target of an action: a DN is masked, a
// name hashed; ip:<address> and version <n> name nobody.
func hideTarget(s string, hash func(string) string) string {
	switch {
	case strings.HasPrefix(s, "ip:"), strings.HasPrefix(s, "version "):
		return s
	case strings.HasPrefix(s, accountTarget):
		return accountTarget + hash(strings.TrimPrefix(s, accountTarget))
	case strings.Contains(s, "="):
		return maskDN(s)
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

// filterWord is what stands in the place of a filter without naming
// anybody: an attribute, or "(invalid)" for a filter that did not parse.
var filterWord = regexp.MustCompile(`^(?:[A-Za-z0-9.;:_-]*|\(invalid\))$`)

// maskFilter masks the values of a filter; a text that is no filter goes
// whole.
func maskFilter(s string) string {
	if filterWord.MatchString(s) {
		return s
	}
	if strings.Trim(filterTerm.ReplaceAllLiteralString(s, ""), "(&|!)") != "" {
		return masked
	}
	return filterTerm.ReplaceAllStringFunc(s, func(term string) string {
		m := filterTerm.FindStringSubmatch(term)
		if m[3] == "*" || strings.EqualFold(m[1], "objectClass") {
			return term
		}
		return "(" + m[1] + m[2] + masked + ")"
	})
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
