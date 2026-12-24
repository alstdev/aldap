//go:build windows

package api

import (
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

// ErrIPCUnsupported is returned where the IPC channel is not available.
var ErrIPCUnsupported = errors.New("ipc: not supported on this platform")

const pipePrefix = `\\.\pipe\`

// ListenIPC opens the named pipe at path (`\\.\pipe\<name>`) with an ACL
// restricted to SYSTEM, Administrators and the account of the service the
// program runs as (pipeSDDL). Remote clients are rejected by
// go-winio (FILE_PIPE_REJECT_REMOTE_CLIENTS); a pipe already served by
// another process is an error.
func ListenIPC(path string) (net.Listener, error) {
	if !strings.HasPrefix(strings.ToLower(path), pipePrefix) || len(path) == len(pipePrefix) {
		return nil, fmt.Errorf("ipc: %q is not a named pipe path (%s<name>)", path, pipePrefix)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("ipc: the account of the program: %w", err)
	}
	ln, err := winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: pipeSDDL(user.User.Sid.String())})
	if err != nil {
		return nil, fmt.Errorf("ipc: %w", err)
	}
	return ln, nil
}
