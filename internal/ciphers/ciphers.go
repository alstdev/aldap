// Package ciphers holds the TLS 1.2 cipher suites Insigno uses (SPEC
// §43.3): one list for every listener and every outgoing connection, and
// the older suites that only a domain controller may still need. TLS 1.3
// has its own suites, and none of this concerns it.
package ciphers

import (
	"crypto/tls"
	"slices"
)

// modern are the suites with an ephemeral key exchange and authenticated
// encryption. Go chooses among them by itself; the order means nothing.
var modern = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

// cbc are the AES-CBC suites with an ephemeral key exchange: Windows
// Server 2012 R2 with an RSA certificate has no other in common with Go.
var cbc = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
}

// Modern returns the suites of every connection.
func Modern() []uint16 { return slices.Clone(modern) }

// WithCBC returns the suites of a connection to a directory server, and of
// a listener with tls.legacy_ciphers: Modern and AES-CBC.
func WithCBC() []uint16 { return append(Modern(), cbc...) }

// CBC reports whether id is one of the AES-CBC suites.
func CBC(id uint16) bool { return slices.Contains(cbc, id) }
