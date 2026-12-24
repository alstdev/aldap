package config

// This file: connections of the event sinks and of the notification
// channels that leave this host without encryption (SPEC §42.9).

import (
	"fmt"
	"net"
	"net/url"
	"strconv"
)

// KeyAllowPlaintext is the key that lets a sink or a channel send without
// encryption to another host.
const KeyAllowPlaintext = "allow_plaintext"

// PlainSink is a sink or a channel that sends without encryption to
// another host.
type PlainSink struct {
	// Path is its table: events.syslog, events.webhook[0].
	Path string
	// Table names it as the configuration file does.
	Table string
	// Key is the key that makes the connection plain, What says how.
	Key, What string
	// Allowed is allow_plaintext.
	Allowed bool
}

// PlainSinks lists the sinks and the channels that send without encryption
// to another host. An address that is not valid is not in the list.
func (c *Config) PlainSinks() []PlainSink {
	var out []PlainSink
	add := func(s PlainSink) {
		if s.What != "" {
			out = append(out, s)
		}
	}
	add(c.Events.Syslog.plain("events.syslog"))
	for i := range c.Events.Webhooks {
		add(c.Events.Webhooks[i].plain(fmt.Sprintf("events.webhook[%d]", i)))
	}
	for i := range c.Notify.Channels {
		add(c.Notify.Channels[i].plain(fmt.Sprintf("notify.channel[%d]", i)))
	}
	return out
}

func (s *SyslogSink) plain(path string) PlainSink {
	p := PlainSink{Path: path, Table: "[events.syslog]", Key: "network", Allowed: s.AllowPlaintext}
	if s.Enabled && (s.Network == "udp" || s.Network == "tcp") {
		if host, _, err := net.SplitHostPort(s.Address); err == nil && host != "" && !isLoopbackHost(host) {
			p.What = "network = " + strconv.Quote(s.Network)
		}
	}
	return p
}

func (w *Webhook) plain(path string) PlainSink {
	return PlainSink{Path: path, Table: "[[events.webhook]] " + strconv.Quote(w.Name), Key: "url", What: plainHTTP(w.URL), Allowed: w.AllowPlaintext}
}

func (c *Channel) plain(path string) PlainSink {
	p := PlainSink{Path: path, Table: "[[notify.channel]] " + strconv.Quote(c.Name), Allowed: c.AllowPlaintext}
	switch c.Type {
	case "telegram":
		p.Key, p.What = "api_base", plainHTTP(c.APIBase)
	case "virola":
		p.Key, p.What = "base_url", plainHTTP(c.BaseURL)
	case "ntfy":
		p.Key, p.What = "server", plainHTTP(c.Server)
	case "webhook":
		p.Key, p.What = "url", plainHTTP(c.URL)
	case "email":
		if p.Key = "tls"; c.TLSMode == "none" && c.SMTPHost != "" && !isLoopbackHost(c.SMTPHost) {
			p.What = `tls = "none"`
		}
	}
	return p
}

// plainHTTP reports an http:// address of another host.
func plainHTTP(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Scheme == "http" && u.Host != "" && !isLoopbackHost(u.Hostname()) {
		return "http://"
	}
	return ""
}

// Warning is the warning of an allowed connection.
func (s PlainSink) Warning() Issue {
	return Issue{Path: s.Path + "." + KeyAllowPlaintext, Msg: fmt.Sprintf("%s: %s sends data to another host without encryption", s.Table, s.What)}
}

// checkPlain refuses a plain connection until its entry allows it.
func checkPlain(rep *Report, s PlainSink) {
	switch {
	case s.What == "":
	case s.Allowed:
		rep.Warnings = append(rep.Warnings, s.Warning())
	default:
		rep.errorf(s.Path+"."+s.Key, "%s to another host is not encrypted: use an encrypted connection, or add the line %s = true to %s", s.What, KeyAllowPlaintext, s.Table)
	}
}

// validateSyslog checks [events.syslog] that is on.
func validateSyslog(rep *Report, path string, s *SyslogSink) {
	if !oneOf(rep, path+".network", s.Network, "tls", "udp", "tcp", "unix") {
		return
	}
	if s.TLSCAFile != "" && s.Network != "tls" {
		rep.errorf(path+".tls_ca_file", `only for network = "tls"`)
	}
	if s.Address == "" {
		rep.errorf(path+".address", "required when syslog.enabled = true")
		return
	}
	if host, _, err := net.SplitHostPort(s.Address); s.Network != "unix" && (err != nil || s.Network == "tls" && host == "") {
		rep.errorf(path+".address", "%q must be host:port for network = %q", s.Address, s.Network)
		return
	}
	checkPlain(rep, s.plain(path))
}
