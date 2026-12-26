// Package breached downloads the lists of breached passwords named by
// link (SPEC §31.8), keeps the last good copy of each in the state
// directory and refreshes them on a schedule. A link may carry a token:
// it never appears in the log, the events or the errors, only its host.
package breached

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"aldap/internal/ciphers"
	"aldap/internal/netguard"
	"aldap/internal/secret"
)

// Reasons of a failed download, as breached_list_failed carries them.
const (
	ReasonAddress  = "address"   // an address of the internal network
	ReasonRedirect = "redirect"  // a redirect to another scheme than https, or more than three
	ReasonTLS      = "tls"       // the certificate of the server is not trusted
	ReasonStatus   = "status"    // the server answered with an error
	ReasonTooLarge = "too_large" // the list, or all lists together, is larger than 256 MiB
	ReasonFormat   = "format"    // the list is not in the format of breached_file
	ReasonShrunk   = "shrunk"    // the list has less than half of the entries of the copy
	ReasonDamaged  = "damaged"   // the stored copy cannot be read or is not what was downloaded
	ReasonTimeout  = "timeout"   // no answer in time
	ReasonNetwork  = "network"   // the connection failed
	ReasonStore    = "store"     // the copy could not be written
)

// MaxRedirects is the number of redirects followed.
const MaxRedirects = 3

// Timeouts of a download.
const (
	dialTimeout   = 10 * time.Second
	headerTimeout = 30 * time.Second
	wholeTimeout  = 15 * time.Minute
)

var errRedirect = errors.New("redirect refused")

// Failure is a failed download: the reason of breached_list_failed and a
// detail for the log that never holds the link.
type Failure struct {
	Reason string
	Detail string
}

func (f *Failure) Error() string { return f.Reason + ": " + f.Detail }

func fail(reason, format string, args ...any) *Failure {
	return &Failure{Reason: reason, Detail: fmt.Sprintf(format, args...)}
}

// ClientOptions builds a Client.
type ClientOptions struct {
	// CAFile verifies the servers instead of the system roots.
	CAFile string
	// AllowPrivate lets the links reach the internal network.
	AllowPrivate bool
	// Proxy chooses the proxy; nil is http.ProxyFromEnvironment.
	Proxy func(*http.Request) (*url.URL, error)
	// Limit is the largest list; zero is 256 MiB.
	Limit int64
	// Resolver resolves names; nil is the system resolver.
	Resolver netguard.Resolver
}

// Client downloads one list.
type Client struct {
	http  *http.Client
	limit int64
}

// NewClient builds the HTTPS client of the downloads: certificate
// verification always on, the internal network refused unless allowed,
// at most MaxRedirects redirects to https only.
func NewClient(o ClientOptions) (*Client, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS12, CipherSuites: ciphers.Modern()}
	if o.CAFile != "" {
		pem, err := secret.ReadRegular(o.CAFile, secret.MaxPEMBytes)
		if err != nil {
			return nil, fmt.Errorf("breached_ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("breached_ca_file: no certificates")
		}
		tc.RootCAs = pool
	}
	proxy := o.Proxy
	if proxy == nil {
		proxy = http.ProxyFromEnvironment
	}
	g := &netguard.Guard{AllowPrivate: o.AllowPrivate, Proxy: proxy, Resolver: o.Resolver, Dialer: &net.Dialer{Timeout: dialTimeout}}
	tr := &http.Transport{
		Proxy: g.ProxyFor, DialContext: g.DialContext, TLSClientConfig: tc, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: dialTimeout, ResponseHeaderTimeout: headerTimeout,
		MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
	}
	limit := o.Limit
	if limit <= 0 {
		limit = maxSize
	}
	return &Client{limit: limit, http: &http.Client{Transport: tr, Timeout: wholeTimeout, CheckRedirect: checkRedirect}}, nil
}

// checkRedirect follows at most MaxRedirects redirects, each to https;
// the address of each is checked again by the transport.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > MaxRedirects || req.URL.Scheme != "https" {
		return errRedirect
	}
	return nil
}

// fetched is the answer of a download.
type fetched struct {
	NotModified bool
	ETag        string
	Modified    string
	Size        int64
}

// get downloads link into w. etag and modified make the request
// conditional; a 304 answer writes nothing.
func (c *Client) get(ctx context.Context, link, etag, modified string, w io.Writer) (fetched, *Failure) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, link, nil)
	if err != nil {
		return fetched{}, fail(ReasonNetwork, "request: the link is not valid")
	}
	req.Header.Set("User-Agent", "aldap")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if modified != "" {
		req.Header.Set("If-Modified-Since", modified)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return fetched{}, classify(err)
	}
	defer resp.Body.Close() //nolint:errcheck // read-only
	switch resp.StatusCode {
	case http.StatusNotModified:
		return fetched{NotModified: true, ETag: etag, Modified: modified}, nil
	case http.StatusOK:
	default:
		return fetched{}, fail(ReasonStatus, "HTTP %d", resp.StatusCode)
	}
	if kind, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && (kind == "text/html" || kind == "application/xhtml+xml") {
		return fetched{}, fail(ReasonFormat, "the answer is a page (%s), not a list", kind)
	}
	if resp.ContentLength > c.limit {
		return fetched{}, fail(ReasonTooLarge, "%d bytes announced", resp.ContentLength)
	}
	n, err := io.Copy(w, io.LimitReader(resp.Body, c.limit+1))
	switch {
	case err != nil:
		var wf writeFailure
		if errors.As(err, &wf) {
			return fetched{}, fail(ReasonStore, "%v", wf.err)
		}
		return fetched{}, classify(err)
	case n > c.limit:
		return fetched{}, fail(ReasonTooLarge, "more than %d bytes", c.limit)
	}
	return fetched{ETag: resp.Header.Get("ETag"), Modified: resp.Header.Get("Last-Modified"), Size: n}, nil
}

// writeFailure marks an error of the copy on disk, not of the network.
type writeFailure struct{ err error }

func (w writeFailure) Error() string { return w.err.Error() }

// fileWriter reports its errors as writeFailure.
type fileWriter struct{ f *os.File }

func (w fileWriter) Write(p []byte) (int, error) {
	n, err := w.f.Write(p)
	if err != nil {
		return n, writeFailure{err}
	}
	return n, nil
}

// classify maps an error of the HTTP client to a reason. The detail is
// the inner error: *url.Error holds the link, its Err does not.
func classify(err error) *Failure {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var (
		unknown   x509.UnknownAuthorityError
		invalid   x509.CertificateInvalidError
		hostname  x509.HostnameError
		verify    *tls.CertificateVerificationError
		header    tls.RecordHeaderError
		netErr    net.Error
		detail    = err.Error()
		isTimeout = errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
	)
	switch {
	case errors.Is(err, netguard.ErrInternal):
		return fail(ReasonAddress, "%s", detail)
	case errors.Is(err, errRedirect):
		return fail(ReasonRedirect, "only %d redirects to https:// are followed", MaxRedirects)
	case errors.As(err, &unknown), errors.As(err, &invalid), errors.As(err, &hostname), errors.As(err, &verify),
		errors.As(err, &header):
		return fail(ReasonTLS, "%s", detail)
	case isTimeout:
		return fail(ReasonTimeout, "%s", detail)
	}
	if strings.Contains(detail, "invalid proxy address") {
		detail = "the proxy of HTTPS_PROXY is not a valid address" // the value may hold the credentials of the proxy
	}
	return fail(ReasonNetwork, "%s", detail)
}
