package egress

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRuleset_Versions: what each version of Landlock is asked for. The
// rules for UDP leave the questions to a DNS server and nothing else, and
// none at all when the address of the core is no name.
func TestRuleset_Versions(t *testing.T) {
	t.Parallel()
	const tcp, send, bind = unix.LANDLOCK_ACCESS_NET_CONNECT_TCP, unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP, unix.LANDLOCK_ACCESS_NET_BIND_UDP
	for _, c := range []struct {
		abi     int
		rule    Rule
		handled uint64
		rules   []portRule
		state   State
	}{
		{0, Rule{Port: 8637, Names: true}, 0, nil, None},
		{3, Rule{Port: 8637, Names: true}, 0, nil, None},
		{4, Rule{Port: 8637, Names: true}, tcp, []portRule{{tcp, 8637}}, TCP},
		{9, Rule{Port: 443}, tcp, []portRule{{tcp, 443}}, TCP},
		{10, Rule{Port: 8637, Names: true}, tcp | send | bind, []portRule{{tcp, 8637}, {send, 53}, {bind, 0}}, All},
		{12, Rule{Port: 8637}, tcp | send | bind, []portRule{{tcp, 8637}}, All},
	} {
		handled, rules, state := ruleset(c.abi, c.rule)
		if handled != c.handled || !slices.Equal(rules, c.rules) || state != c.state {
			t.Errorf("version %d, %+v: %#x %v %s", c.abi, c.rule, handled, rules, state)
		}
	}
}

// TestSocketFilter_Calls runs the filter over the calls a program may make:
// sockets of TCP and UDP and local ones are made, everything else that
// opens a connection is refused.
func TestSocketFilter_Calls(t *testing.T) {
	t.Parallel()
	const arch = unix.AUDIT_ARCH_X86_64
	const refused = unix.SECCOMP_RET_ERRNO | uint32(unix.EPROTONOSUPPORT)
	for _, c := range []struct {
		name                       string
		arch, nr, domain, protocol uint32
		want                       uint32
	}{
		{"TCP", arch, unix.SYS_SOCKET, unix.AF_INET, unix.IPPROTO_TCP, unix.SECCOMP_RET_ALLOW},
		{"TCP over IPv6", arch, unix.SYS_SOCKET, unix.AF_INET6, 0, unix.SECCOMP_RET_ALLOW},
		{"UDP", arch, unix.SYS_SOCKET, unix.AF_INET, unix.IPPROTO_UDP, unix.SECCOMP_RET_ALLOW},
		{"local", arch, unix.SYS_SOCKET, unix.AF_UNIX, 0, unix.SECCOMP_RET_ALLOW},
		{"MPTCP", arch, unix.SYS_SOCKET, unix.AF_INET, unix.IPPROTO_MPTCP, refused},
		{"MPTCP over IPv6", arch, unix.SYS_SOCKET, unix.AF_INET6, unix.IPPROTO_MPTCP, refused},
		{"SCTP", arch, unix.SYS_SOCKET, unix.AF_INET, unix.IPPROTO_SCTP, refused},
		{"SMC", arch, unix.SYS_SOCKET, unix.AF_SMC, 0, refused},
		{"VSOCK", arch, unix.SYS_SOCKET, unix.AF_VSOCK, 0, refused},
		{"io_uring", arch, unix.SYS_IO_URING_SETUP, 0, 0, refused},
		{"x32", arch, x32 | unix.SYS_SOCKET, unix.AF_INET, 0, refused},
		{"another architecture", unix.AUDIT_ARCH_I386, unix.SYS_SOCKET, unix.AF_INET, 0, refused},
		{"another call", arch, unix.SYS_READ, unix.AF_SMC, unix.IPPROTO_MPTCP, unix.SECCOMP_RET_ALLOW},
	} {
		data := map[uint32]uint32{dataNr: c.nr, dataArch: c.arch, dataDomain: c.domain, dataProtocol: c.protocol}
		if got := runFilter(t, socketFilter(arch), data); got != c.want {
			t.Errorf("%s: %#x, want %#x", c.name, got, c.want)
		}
	}
	for goarch, want := range map[string]uint32{"amd64": unix.AUDIT_ARCH_X86_64, "arm64": unix.AUDIT_ARCH_AARCH64, "386": 0} {
		if auditArch(goarch) != want {
			t.Errorf("%s: %#x", goarch, auditArch(goarch))
		}
	}
}

// runFilter is the machine of the kernel for the instructions used here.
func runFilter(t *testing.T, f []unix.SockFilter, data map[uint32]uint32) uint32 {
	t.Helper()
	var a uint32
	for pc := 0; pc < len(f); pc++ {
		in, skip := f[pc], uint8(0)
		switch in.Code {
		case unix.BPF_LD | unix.BPF_W | unix.BPF_ABS:
			v, ok := data[in.K]
			if !ok {
				t.Fatalf("instruction %d reads offset %d", pc, in.K)
			}
			a = v
		case unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K:
			if skip = in.Jf; a == in.K {
				skip = in.Jt
			}
		case unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K:
			if skip = in.Jf; a >= in.K {
				skip = in.Jt
			}
		case unix.BPF_RET | unix.BPF_K:
			return in.K
		default:
			t.Fatalf("instruction %d has the unknown code %#x", pc, in.Code)
		}
		pc += int(skip)
	}
	t.Fatal("the filter ends without an answer")
	return 0
}

// landlockABI is the version of the kernel the test runs on, 0 without
// Landlock.
func landlockABI() int {
	abi, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(abi)
}

// buildProbe builds testdata/probe without cgo, as the programs are.
func buildProbe(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "probe")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", bin, "./testdata/probe")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func listenTCP(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().String()
}

// TestLimit_Process covers TESTING.md 474: after the limit no thread of the
// process, not even one that was there before, opens a TCP connection to
// another port than that of the core; the core stays within reach and an
// open connection works on.
func TestLimit_Process(t *testing.T) {
	t.Parallel()
	bin := buildProbe(t)
	core, other := listenTCP(t), listenTCP(t)
	_, port, err := net.SplitHostPort(core)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	cmd := exec.CommandContext(t.Context(), bin, port, "names", other, "tcp:"+core, "tcp:"+other, "mptcp:"+other, "smc:"+other)
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	want := []string{"state tcp_udp <nil>", "tcp:" + core + " ok", "tcp:" + other + " refused", "mptcp:" + other + " refused", "smc:" + other + " refused", "open connection ok"}
	switch abi := landlockABI(); {
	case abi < abiTCP:
		if !strings.HasPrefix(out.String(), "state none "+ErrUnsupported.Error()) {
			t.Errorf("a kernel without the rules:\n%s", out.String())
		}
		t.Skipf("Landlock version %d of this kernel has no rules for connections", abi)
	case abi < abiUDP:
		want[0] = "state tcp <nil>"
	}
	if got := strings.Split(strings.TrimSpace(out.String()), "\n"); !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", out.String(), strings.Join(want, "\n"))
	}
}
