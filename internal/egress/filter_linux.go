package egress

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Offsets in struct seccomp_data of <linux/seccomp.h>; the arguments are
// of 64 bits, and the low half comes first on every system built here.
const (
	dataNr       = 0
	dataArch     = 4
	dataDomain   = 16
	dataProtocol = 32
)

// x32 marks the calls of the x32 interface, which have the architecture of
// the usual ones.
const x32 = 0x40000000

// auditArch is the architecture of the system calls of this program, 0 when
// the filter does not know it.
func auditArch(goarch string) uint32 {
	switch goarch {
	case "amd64":
		return unix.AUDIT_ARCH_X86_64
	case "arm64":
		return unix.AUDIT_ARCH_AARCH64
	}
	return 0
}

// socketFilter is the program that refuses every socket but those of TCP
// and UDP over IP and the local ones: the rules of Landlock do not see
// MPTCP and SMC, which any TCP server answers, nor SCTP. It also refuses
// the calls of another architecture and io_uring, which open sockets past a
// filter.
func socketFilter(arch uint32) []unix.SockFilter {
	const (
		load  = unix.BPF_LD | unix.BPF_W | unix.BPF_ABS
		equal = unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K
		least = unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K
		ret   = unix.BPF_RET | unix.BPF_K
	)
	// Jt and Jf are how many instructions a true and a false answer skip.
	return []unix.SockFilter{
		0:  {Code: load, K: dataArch},
		1:  {Code: equal, K: arch, Jf: 13}, // else 15
		2:  {Code: load, K: dataNr},
		3:  {Code: least, K: x32, Jt: 11},                     // 15
		4:  {Code: equal, K: unix.SYS_IO_URING_SETUP, Jt: 10}, // 15
		5:  {Code: equal, K: unix.SYS_SOCKET, Jf: 8},          // else 14
		6:  {Code: load, K: dataDomain},
		7:  {Code: equal, K: unix.AF_UNIX, Jt: 6},  // 14
		8:  {Code: equal, K: unix.AF_INET, Jt: 1},  // 10
		9:  {Code: equal, K: unix.AF_INET6, Jf: 5}, // else 15
		10: {Code: load, K: dataProtocol},
		11: {Code: equal, K: 0, Jt: 2},                // 14
		12: {Code: equal, K: unix.IPPROTO_TCP, Jt: 1}, // 14
		13: {Code: equal, K: unix.IPPROTO_UDP, Jf: 1}, // else 15
		14: {Code: ret, K: unix.SECCOMP_RET_ALLOW},
		15: {Code: ret, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPROTONOSUPPORT)},
	}
}

// refuseOtherSockets puts the filter on every thread of the process. The
// calling thread must have no_new_privs.
func refuseOtherSockets() error {
	arch := auditArch(runtime.GOARCH)
	if arch == 0 {
		return errors.New("no filter of system calls for " + runtime.GOARCH)
	}
	f := socketFilter(arch)
	prog := unix.SockFprog{Len: uint16(len(f)), Filter: &f[0]}                                                                                       //nolint:gosec // G115: a list of 16
	thread, _, errno := unix.Syscall(unix.SYS_SECCOMP, unix.SECCOMP_SET_MODE_FILTER, unix.SECCOMP_FILTER_FLAG_TSYNC, uintptr(unsafe.Pointer(&prog))) //nolint:gosec // G103: the argument of the system call, a struct of golang.org/x/sys
	runtime.KeepAlive(f)
	switch {
	case errno != 0:
		return fmt.Errorf("seccomp: %w", errno)
	case thread != 0:
		return errors.New("seccomp: a thread did not take the filter on")
	}
	return nil
}
