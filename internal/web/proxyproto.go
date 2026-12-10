package web

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// proxyHeaderTimeout bounds the wait for a PROXY protocol header.
const proxyHeaderTimeout = 5 * time.Second

// maxProxyV2 bounds the address block and the TLVs of a version 2 header.
const maxProxyV2 = 2048

var (
	errProxyHeader = errors.New("web: PROXY protocol header is missing or malformed")
	proxyV2Sig     = []byte("\r\n\r\n\x00\r\nQUIT\n")
)

// proxyListener expects a PROXY protocol header (version 1 or 2) on every
// connection of a trusted proxy and takes the address of the browser from
// it. A connection of any other peer is served as it is, without a
// header: only trusted_proxies may name another address.
type proxyListener struct {
	net.Listener
	trusted []netip.Prefix
}

func (l *proxyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if !trustedAddr(l.trusted, addrOf(c.RemoteAddr())) {
		return c, nil
	}
	return &proxyConn{Conn: c, br: bufio.NewReader(c)}, nil
}

// proxyConn reads the header before the first byte of the connection is
// used. The header is read in the goroutine of the connection, never in
// Accept, so a silent peer does not hold the listener.
type proxyConn struct {
	net.Conn
	br     *bufio.Reader
	once   sync.Once
	remote net.Addr
	err    error
}

func (c *proxyConn) header() {
	c.once.Do(func() {
		_ = c.SetReadDeadline(time.Now().Add(proxyHeaderTimeout)) //nolint:errcheck // a failed deadline ends in a failed read
		c.remote, c.err = readProxyHeader(c.br)
		_ = c.SetReadDeadline(time.Time{}) //nolint:errcheck // the server sets its own deadlines next
	})
}

func (c *proxyConn) Read(b []byte) (int, error) {
	c.header()
	if c.err != nil {
		return 0, c.err
	}
	return c.br.Read(b)
}

// RemoteAddr is the address the header gives, or the peer when the header
// says the connection is the proxy's own (LOCAL, UNKNOWN).
func (c *proxyConn) RemoteAddr() net.Addr {
	c.header()
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

// readProxyHeader consumes one header. A nil address with a nil error
// means the header carries no address.
func readProxyHeader(br *bufio.Reader) (net.Addr, error) {
	first, err := br.Peek(1)
	if err != nil {
		return nil, errProxyHeader
	}
	if first[0] == 'P' {
		return readProxyV1(br)
	}
	return readProxyV2(br)
}

func readProxyV1(br *bufio.Reader) (net.Addr, error) {
	// The longest version 1 line is 107 bytes with the line end.
	var line []byte
	for len(line) < 108 {
		b, err := br.ReadByte()
		if err != nil {
			return nil, errProxyHeader
		}
		line = append(line, b)
		if b == '\n' {
			break
		}
	}
	text, ok := strings.CutSuffix(string(line), "\r\n")
	if !ok {
		return nil, errProxyHeader
	}
	f := strings.Split(text, " ")
	if len(f) < 2 || f[0] != "PROXY" {
		return nil, errProxyHeader
	}
	if f[1] == "UNKNOWN" {
		return nil, nil
	}
	if len(f) != 6 || (f[1] != "TCP4" && f[1] != "TCP6") {
		return nil, errProxyHeader
	}
	src, err := netip.ParseAddr(f[2])
	if err != nil || (f[1] == "TCP4") != src.Is4() {
		return nil, errProxyHeader
	}
	port, err := strconv.ParseUint(f[4], 10, 16)
	if err != nil {
		return nil, errProxyHeader
	}
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, uint16(port))), nil
}

func readProxyV2(br *bufio.Reader) (net.Addr, error) {
	head := make([]byte, 16)
	if _, err := io.ReadFull(br, head); err != nil || !bytes.Equal(head[:12], proxyV2Sig) {
		return nil, errProxyHeader
	}
	if head[12]>>4 != 2 {
		return nil, errProxyHeader
	}
	cmd, fam := head[12]&0x0f, head[13]
	n := int(binary.BigEndian.Uint16(head[14:16]))
	if n > maxProxyV2 {
		return nil, errProxyHeader
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(br, body); err != nil {
		return nil, errProxyHeader
	}
	switch cmd {
	case 0: // LOCAL: a connection of the proxy itself
		return nil, nil
	case 1:
	default:
		return nil, errProxyHeader
	}
	switch fam {
	case 0x11: // TCP over IPv4
		if n < 12 {
			return nil, errProxyHeader
		}
		src, _ := netip.AddrFromSlice(body[0:4])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src, binary.BigEndian.Uint16(body[8:10]))), nil
	case 0x21: // TCP over IPv6
		if n < 36 {
			return nil, errProxyHeader
		}
		src, _ := netip.AddrFromSlice(body[0:16])
		return net.TCPAddrFromAddrPort(netip.AddrPortFrom(src.Unmap(), binary.BigEndian.Uint16(body[32:34]))), nil
	case 0x00: // UNSPEC
		return nil, nil
	}
	return nil, fmt.Errorf("%w: address family %#x", errProxyHeader, fam)
}

// addrOf extracts the IP address of a network address.
func addrOf(a net.Addr) netip.Addr {
	if t, ok := a.(*net.TCPAddr); ok {
		return t.AddrPort().Addr().Unmap()
	}
	if a == nil {
		return netip.Addr{}
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap()
}

// trustedAddr reports whether an address belongs to trusted_proxies.
func trustedAddr(trusted []netip.Prefix, a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range trusted {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
