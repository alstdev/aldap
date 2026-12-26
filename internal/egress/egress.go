// Package egress limits the new outgoing connections of a program to one
// port, for the whole process and until it ends (SPEC §43.5): a web
// container that was taken over then opens nothing but connections to the
// core. It uses Landlock and a filter of system calls, two parts of the
// Linux kernel that need no privilege; a kernel without the first leaves
// the program as it was.
package egress

import (
	"errors"
	"net/netip"
	"net/url"
	"strconv"
)

// State tells what of the outgoing connections is limited.
type State string

// States of the limit.
const (
	// All: TCP and UDP.
	All State = "tcp_udp"
	// TCP: the kernel has no rules for UDP.
	TCP State = "tcp"
	// None: nothing is limited.
	None State = "none"
)

// Valid reports whether s is one of the states.
func (s State) Valid() bool { return s == All || s == TCP || s == None }

// ErrUnsupported says that this system cannot limit the connections of a process.
var ErrUnsupported = errors.New("the kernel has no rules for network connections (Landlock of Linux 6.7 or later)")

// Rule is what stays allowed.
type Rule struct {
	// Port is the TCP port new connections may go to, at any address.
	Port uint16
	// Names: the address is found by its name, so questions to a DNS
	// server stay allowed.
	Names bool
}

// RuleFor is the rule for a program that connects to one https address.
func RuleFor(address string) (Rule, error) {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return Rule{}, errors.New("egress: the address is not a URL")
	}
	_, err = netip.ParseAddr(u.Hostname())
	r := Rule{Port: 443, Names: err != nil}
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return Rule{}, errors.New("egress: the port of the address is not a port")
		}
		r.Port = uint16(n)
	}
	return r, nil
}

// Limit applies r to every thread of the process, those started later
// included. Open connections and listeners stay as they are. It cannot be
// taken back. An error with a state other than None tells what of the limit
// is not in force.
func Limit(r Rule) (State, error) { return limit(r) }
