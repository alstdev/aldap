// Command probe limits itself and then tries what is given on the command
// line, each from several threads: "tcp:192.0.2.1:443", "udp:...",
// "mptcp:...", "smc:..." or "lookup:" with a DNS server. It prints one line
// for each and whether an open connection still works (TestLimit_Process).
package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"aldap/internal/egress"
)

func try(ctx context.Context, what string) error {
	kind, addr, _ := strings.Cut(what, ":")
	switch kind {
	case "mptcp", "smc":
		// Past net.Dialer, which falls back to TCP without a word.
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			return err
		}
		domain, protocol := syscall.AF_INET, 262
		if kind == "smc" {
			domain, protocol = 43, 0
		}
		fd, err := syscall.Socket(domain, syscall.SOCK_STREAM, protocol)
		if err != nil {
			return err
		}
		defer syscall.Close(fd)
		return syscall.Connect(fd, &syscall.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()})
	case "lookup":
		// The resolver of Go asks the server given here, over UDP.
		r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
		_, err := r.LookupHost(ctx, "core.example.org.")
		return err
	default:
		c, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, kind, addr)
		if err != nil {
			return err
		}
		return c.Close()
	}
}

func main() {
	ctx := context.Background()
	port, err := strconv.ParseUint(os.Args[1], 10, 16)
	if err != nil {
		panic(err)
	}
	open, err := (&net.Dialer{}).DialContext(ctx, "tcp", os.Args[3])
	if err != nil {
		panic(err)
	}
	// Threads that exist before the limit, each held by a goroutine.
	const threads = 8
	start := make(chan struct{})
	results := make([]map[string]error, threads)
	var ready, done sync.WaitGroup
	for i := range threads {
		ready.Add(1)
		done.Go(func() {
			runtime.LockOSThread()
			ready.Done()
			<-start
			results[i] = map[string]error{}
			for _, what := range os.Args[4:] {
				results[i][what] = try(ctx, what)
			}
		})
	}
	ready.Wait()
	state, err := egress.Limit(egress.Rule{Port: uint16(port), Names: os.Args[2] == "names"})
	fmt.Printf("state %s %v\n", state, err)
	close(start)
	done.Wait()
	for _, what := range os.Args[4:] {
		answers := map[string]bool{}
		for _, r := range results {
			switch err := r[what]; {
			case err == nil:
				answers["ok"] = true
			case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPROTONOSUPPORT), errors.Is(err, syscall.EAFNOSUPPORT):
				answers["refused"] = true
			default:
				answers[err.Error()] = true
			}
		}
		for a := range answers {
			fmt.Printf("%s %s\n", what, a)
		}
	}
	if _, err := open.Write([]byte("still here")); err != nil {
		fmt.Printf("open connection %v\n", err)
	} else {
		fmt.Println("open connection ok")
	}
}
