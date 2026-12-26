package main

// This file: the files a draft names for reading. The core reads them once
// the change is confirmed on the server, so the draft reads them first, the
// same way: a regular file of a bounded size (SPEC §33.6). A finding names
// the file and never its content.

import (
	"fmt"
	"slices"
	"strings"

	"aldap/internal/config"
	"aldap/internal/notify"
	"aldap/internal/tlsutil"
	"aldap/internal/vdir"
)

// unreadableFiles finds the files the keys of changed name that the core
// could not read: authorities of certificates, the certificate and the key
// of a listener, templates of notifications and invented users. The files
// of the API are tried with its addresses.
func unreadableFiles(merged *config.Config, changed []string) []config.Issue {
	var out []config.Issue
	try := func(read func(path string) error, path string, keys ...string) {
		if path == "" || !slices.ContainsFunc(keys, func(key string) bool { return names(changed, key) }) {
			return
		}
		if err := read(path); err != nil {
			out = append(out, config.Issue{Path: keys[0], Msg: err.Error()})
		}
	}
	authorities := func(path string) error {
		_, err := tlsutil.LoadCertPool(path)
		return err
	}
	pair := func(t config.TLS) func(string) error {
		return func(string) error {
			_, err := tlsutil.LoadServerCert(t.Cert, t.Key)
			return err
		}
	}
	external := func(t config.TLS) string {
		if t.Mode != tlsutil.ModeExternal || t.Cert == "" {
			return ""
		}
		return t.Key
	}
	try(authorities, merged.TLS.ClientCA, "tls.client_ca")
	try(pair(merged.TLS), external(merged.TLS), "tls.key", "tls.cert", "tls.mode")
	try(authorities, merged.Migration.TLSCAFile, "migration.tls_ca_file")
	for _, name := range sortedKeys(merged.Upstreams) {
		try(authorities, merged.Upstreams[name].TLSCAFile, "upstream."+name+".tls_ca_file")
	}
	for _, name := range sortedKeys(merged.Profiles) {
		p, pp := merged.Profiles[name], "profile."+name
		t := effectiveTLS(merged.TLS, p.TLS)
		if p.TLS.ClientCA != nil {
			try(authorities, *p.TLS.ClientCA, pp+".tls.client_ca")
		}
		try(pair(t), external(t), pp+".tls.key", pp+".tls.cert", pp+".tls.mode")
		try(func(path string) error {
			_, err := vdir.ReadMock(path)
			return err
		}, p.Mock.File, pp+".mock.file")
	}
	try(authorities, merged.Events.Syslog.TLSCAFile, "events.syslog.tls_ca_file")
	for i, w := range merged.Events.Webhooks {
		try(authorities, w.TLSCAFile, fmt.Sprintf("events.webhook[%d].tls_ca_file", i))
	}
	for i, ch := range merged.Notify.Channels {
		try(authorities, ch.TLSCAFile, fmt.Sprintf("notify.channel[%d].tls_ca_file", i))
		try(func(dir string) error {
			_, err := notify.ReadTemplates(dir)
			return err
		}, ch.TemplateDir, fmt.Sprintf("notify.channel[%d].template_dir", i))
	}
	return out
}

// names reports whether one of the keys the console sets is key or the
// array of tables that holds it.
func names(keys []string, key string) bool {
	array, _, _ := strings.Cut(key, "[")
	return slices.Contains(keys, key) || slices.Contains(keys, array)
}
