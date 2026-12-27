package main

// This file: what aldap check asks of the server that runs, over its socket.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/BurntSushi/toml"

	"aldap/internal/term"
)

// maxIPCAnswer bounds an answer of the running server.
const maxIPCAnswer = 16 << 20

// ipcRefusal is an answer other than 200.
type ipcRefusal struct {
	status int
	msg    string
}

func (e *ipcRefusal) Error() string {
	if e.msg == "" {
		return fmt.Sprintf("status %d", e.status)
	}
	return term.CleanText(e.msg)
}

// notThere reports a server that has nothing behind the path: one of an older
// version, or without a store.
func notThere(err error) bool {
	var no *ipcRefusal
	return errors.As(err, &no) && no.status == http.StatusNotFound
}

// ipcGet reads path from the server behind the socket into v: JSON, or TOML
// where the server says so.
func ipcGet(ctx context.Context, socket, path string, v any) error {
	c := http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "unix", socket)
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://aldap"+path, http.NoBody)
	if err != nil {
		return err
	}
	resp, err := c.Do(req)
	if err != nil {
		return fmt.Errorf("aldap does not answer: %w", err)
	}
	defer func() { _ = resp.Body.Close() }() //nolint:errcheck // the answer is read
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxIPCAnswer))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		var no struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &no) //nolint:errcheck // the status alone is an answer too
		return &ipcRefusal{status: resp.StatusCode, msg: no.Error}
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/toml") {
		_, err := toml.NewDecoder(bytes.NewReader(body)).Decode(v)
		return err
	}
	return json.Unmarshal(body, v)
}
