package applog

// This file: what of a line is about people.

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"slices"
	"strings"
)

// Personal are the attributes that name a person or the address of a
// client. A line keeps neither the value nor the name of the attribute.
var Personal = []string{"account", "by", "client", "client_ip", "ip", "names", "peer", "rdn", "source_ip", "upstream_dn"}

// whole are the attributes with the DN of a service account, of a group or
// of a certificate, which stay as they are.
var whole = []string{"bind_dn", "directory_dn", "dn", "groups", "subject"}

// Person marks a value that may be a name or an address under an attribute
// that is not one of Personal elsewhere, such as the key of a lock.
type Person string

// cleaner takes the people out of the lines on their way to h.
type cleaner struct {
	h      slog.Handler
	people bool
}

// Enabled implements slog.Handler.
func (c cleaner) Enabled(ctx context.Context, l slog.Level) bool { return c.h.Enabled(ctx, l) }

// Handle implements slog.Handler.
func (c cleaner) Handle(ctx context.Context, r slog.Record) error {
	if c.people {
		return c.h.Handle(ctx, r)
	}
	out := slog.NewRecord(r.Time, r.Level, Text(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if a, ok := clean(a); ok {
			out.AddAttrs(a)
		}
		return true
	})
	return c.h.Handle(ctx, out)
}

// WithAttrs implements slog.Handler.
func (c cleaner) WithAttrs(attrs []slog.Attr) slog.Handler {
	if !c.people {
		attrs = cleanAll(attrs)
	}
	return cleaner{h: c.h.WithAttrs(attrs), people: c.people}
}

// WithGroup implements slog.Handler.
func (c cleaner) WithGroup(name string) slog.Handler {
	return cleaner{h: c.h.WithGroup(name), people: c.people}
}

func cleanAll(attrs []slog.Attr) []slog.Attr {
	out := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		if a, ok := clean(a); ok {
			out = append(out, a)
		}
	}
	return out
}

// clean is the attribute without what is about people; false: nothing is
// left of it.
func clean(a slog.Attr) (slog.Attr, bool) {
	switch {
	case slices.Contains(Personal, a.Key):
		return slog.Attr{}, false
	case slices.Contains(whole, a.Key):
		return a, true
	}
	v := a.Value.Resolve()
	switch v.Kind() {
	case slog.KindString:
		if a.Key == "path" {
			return slog.String(a.Key, shortPath(v.String())), true
		}
		return slog.String(a.Key, Text(v.String())), true
	case slog.KindGroup:
		list := cleanAll(v.Group())
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(list...)}, len(list) > 0
	case slog.KindAny:
		switch x := v.Any().(type) {
		case Person:
			return slog.Attr{}, false
		case []string:
			list := make([]string, len(x))
			for i, s := range x {
				list[i] = Text(s)
			}
			return slog.Any(a.Key, list), true
		case nil:
			return a, true
		default: // an error, an address of a listener, a structure
			return slog.String(a.Key, Text(fmt.Sprint(x))), true
		}
	default:
		return a, true // a number, a time, true or false
	}
}

// mask stands in the place of a name or of an address.
const mask = "?"

var (
	// parts are the names and values of a DN; the last value ends with the
	// word, as only the last one stands before other text.
	parts = regexp.MustCompile(`\b[A-Za-z][A-Za-z0-9-]*=(?:(?:\\.|[^,+"()\\])*[,+] *[A-Za-z][A-Za-z0-9-]*=)*(?:\\.|[^\s,+"'();\\])*`)
	// part is one name and value of them.
	part = regexp.MustCompile(`([A-Za-z][A-Za-z0-9-]*)=((?:\\.|[^,+"()\\])*)`)
	// login is a name with a domain, an address of mail too.
	login = regexp.MustCompile(`[^\s"'<>(),;:=@\\/]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)`)
	// called is a name in quotes after what it is the name of.
	called = regexp.MustCompile(`(?i)\b(accounts?|users?|logins?|administrators?|person|people|entry|entries|of|blocks?|after|attribute type) "(?:\\.|[^"\\])*"`)
	// link is an address of the web or of the API.
	link = regexp.MustCompile(`(https?://[^\s"/]+)(/[^\s"]*)`)
	// call is a call of the API in the errors of its client.
	call = regexp.MustCompile(`\b(GET|HEAD|POST|PUT|PATCH|DELETE) (/[^\s"]*)`)
	// end is the other end of a connection in the errors of net and net/http.
	end = regexp.MustCompile(`(->| from )(\S+)`)
)

// places are the attributes of a DN that name a place in the tree, names
// those that name an entry whatever stands beside them.
var (
	places = []string{"dc", "ou", "o", "c", "l", "st"}
	names  = []string{"cn", "uid", "samaccountname", "userprincipalname", "mail", "sn", "givenname", "displayname", "member", "distinguishedname"}
)

// Text is a text of a line without the names of people: the names in DNs,
// logins with a domain, names in quotes after «account» and the like, the
// ends of the addresses of pages and calls, and the address of the other end
// of a connection.
func Text(s string) string {
	if strings.Contains(s, "=") {
		s = parts.ReplaceAllStringFunc(s, hideDN)
	}
	if strings.Contains(s, "@") {
		s = login.ReplaceAllString(s, mask+"@$1")
	}
	if strings.Contains(s, `"`) {
		s = called.ReplaceAllString(s, `$1 "`+mask+`"`)
	}
	if strings.Contains(s, "://") {
		s = link.ReplaceAllStringFunc(s, func(u string) string {
			m := link.FindStringSubmatch(u)
			return m[1] + shortPath(m[2])
		})
	}
	if strings.Contains(s, " /") {
		s = call.ReplaceAllStringFunc(s, func(c string) string {
			method, path, _ := strings.Cut(c, " ")
			short := strings.TrimRight(path, ":,;")
			return method + " " + shortPath(short) + path[len(short):]
		})
	}
	if strings.Contains(s, "->") || strings.Contains(s, " from ") {
		s = end.ReplaceAllStringFunc(s, hideEnd)
	}
	return s
}

// shortPath is the path of a page or of a call without what comes after its
// first word, which may name a person.
func shortPath(p string) string {
	p, _, _ = strings.Cut(p, "?")
	words := strings.Split(strings.TrimPrefix(p, "/"), "/")
	n := 0
	for n < len(words)-1 && slices.Contains([]string{"v1", "web", "admin", "portal"}, words[n]) {
		n++
	}
	if n+1 >= len(words) {
		return p
	}
	return "/" + strings.Join(words[:n+1], "/") + "/…"
}

// hideDN masks the values that name an entry in the parts of a DN; what is
// no DN, such as a setting with its value, stays.
func hideDN(s string) string {
	all := part.FindAllStringSubmatch(s, -1)
	if !slices.ContainsFunc(all, func(p []string) bool { return len(all) > 1 && has(places, p[1]) || has(names, p[1]) }) {
		return s
	}
	return part.ReplaceAllStringFunc(s, func(p string) string {
		name, _, _ := strings.Cut(p, "=")
		if has(places, name) {
			return p
		}
		return name + "=" + mask
	})
}

func has(list []string, name string) bool { return slices.Contains(list, strings.ToLower(name)) }

// hideEnd masks the address after «->» or «from».
func hideEnd(s string) string {
	i := strings.LastIndexAny(s, "> ") + 1
	addr := strings.TrimRight(s[i:], ":,;.)")
	if _, err := netip.ParseAddrPort(addr); err != nil {
		if _, err := netip.ParseAddr(strings.Trim(addr, "[]")); err != nil {
			return s
		}
	}
	return s[:i] + mask + s[i+len(addr):]
}
