package egress

import (
	"fmt"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Versions of Landlock that brought the rules for TCP and for UDP.
const (
	abiTCP = 4
	abiUDP = 10
)

const (
	portDNS = 53
	// ruleNetPort is LANDLOCK_RULE_NET_PORT of <linux/landlock.h>, which
	// golang.org/x/sys does not name.
	ruleNetPort = 2
)

// portRule is struct landlock_net_port_attr of <linux/landlock.h>.
type portRule struct {
	access uint64
	port   uint64
}

// ruleset is what a kernel of the version abi is asked for: the kinds of
// access that are refused unless a rule allows them, and the rules.
func ruleset(abi int, r Rule) (handled uint64, rules []portRule, state State) {
	switch {
	case abi < abiTCP:
		return 0, nil, None
	case abi < abiUDP:
		state = TCP
	default:
		state = All
	}
	handled = unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
	rules = []portRule{{unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, uint64(r.Port)}}
	if state == All {
		handled |= unix.LANDLOCK_ACCESS_NET_BIND_UDP | unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
		if r.Names {
			// A question leaves from a port the kernel picks: port 0 of the
			// right to bind stands for that.
			rules = append(rules, portRule{unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP, portDNS}, portRule{unix.LANDLOCK_ACCESS_NET_BIND_UDP, 0})
		}
	}
	return handled, rules, state
}

func limit(r Rule) (State, error) {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return None, fmt.Errorf("%w: %w", ErrUnsupported, errno)
	}
	handled, rules, state := ruleset(int(abi), r)
	if state == None {
		return None, ErrUnsupported
	}
	attr := unix.LandlockRulesetAttr{Handled_access_net: handled}
	// The first two fields only: an older kernel knows no more of them.
	size := unsafe.Offsetof(attr.Scoped)
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0) //nolint:gosec // G103: the argument of the system call, a struct of golang.org/x/sys
	if errno != 0 {
		return None, fmt.Errorf("landlock_create_ruleset: %w", errno)
	}
	defer unix.Close(int(fd)) //nolint:errcheck // the rules are in force or not used
	for i := range rules {
		if _, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, fd, ruleNetPort, uintptr(unsafe.Pointer(&rules[i])), 0, 0, 0); errno != 0 { //nolint:gosec // G103: the argument of the system call, a struct of its header
			return None, fmt.Errorf("landlock_add_rule: %w", errno)
		}
	}
	runtime.KeepAlive(rules)
	// Every thread takes the rules on: a goroutine runs on any of them, and
	// a new thread is a copy of an old one. A build with cgo cannot do it.
	if _, _, errno := syscall.AllThreadsSyscall6(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0, 0); errno != 0 {
		return None, fmt.Errorf("no_new_privs: %w", errno)
	}
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		return None, fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	if err := refuseOtherSockets(); err != nil {
		return state, fmt.Errorf("sockets of other protocols, MPTCP among them, are not refused: %w", err)
	}
	return state, nil
}
