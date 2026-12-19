package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"golang.org/x/term"

	"aldap/internal/profile"
	"aldap/internal/totp"
)

// Files of the emergency administrator of the panel (SPEC §19.2).
const (
	adminHashName = "web_admin_password_hash"
	adminTOTPName = "web_admin_totp_secret"

	// adminPasswordMin and adminPasswordMax bound the password in
	// characters and bytes.
	adminPasswordMin = 12
	adminPasswordMax = 1024
)

// errPasswordRead reports a password that could not be read; it never
// carries the input.
var errPasswordRead = errors.New("the password could not be read")

// readAdminPassword takes the new password: asked twice without echo on
// a terminal, one line from standard input otherwise.
func (s *session) readAdminPassword() ([]byte, error) {
	if !s.app.interactive {
		line, err := s.app.in.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, errPasswordRead
		}
		return checkAdminPassword(strings.TrimRight(line, "\r\n"))
	}
	ask := s.app.askSecret
	if ask == nil {
		ask = askSecret
	}
	first, err := ask(s.ctx(), "New password of the emergency administrator: ", s.app.stderr)
	if err != nil {
		return nil, err
	}
	pw, err := checkAdminPassword(first)
	if err != nil {
		return nil, err
	}
	second, err := ask(s.ctx(), "Repeat the password: ", s.app.stderr)
	if err != nil {
		wipe(pw)
		return nil, err
	}
	if second != first {
		wipe(pw)
		return nil, errors.New("the passwords differ; nothing was created")
	}
	return pw, nil
}

func checkAdminPassword(p string) ([]byte, error) {
	switch {
	case !utf8.ValidString(p) || strings.ContainsAny(p, "\x00\r\n"):
		return nil, errors.New("the password must be one line of text")
	case utf8.RuneCountInString(p) < adminPasswordMin:
		return nil, fmt.Errorf("the password is too short: at least %d characters", adminPasswordMin)
	case len(p) > adminPasswordMax:
		return nil, fmt.Errorf("the password is too long: at most %d bytes", adminPasswordMax)
	}
	return []byte(p), nil
}

// askSecret reads one line from the terminal without showing it.
func askSecret(ctx context.Context, prompt string, out io.Writer) (string, error) {
	return readSecret(ctx, os.Stdin, prompt, out)
}

// readSecret puts the terminal in into raw mode and reads one line with
// golang.org/x/term, which shows neither the text nor a mask of its
// length. Ctrl+C, Ctrl+D on an empty line and the end of ctx abort; the
// terminal state is restored on every way out.
func readSecret(ctx context.Context, in *os.File, prompt string, out io.Writer) (line string, err error) {
	fd := int(in.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return "", errPasswordRead
	}
	defer func() {
		if rerr := term.Restore(fd, old); rerr != nil && err == nil {
			line, err = "", errPasswordRead
		}
	}()
	t := term.NewTerminal(struct {
		io.Reader
		io.Writer
	}{in, out}, "")
	type result struct {
		line string
		err  error
	}
	done := make(chan result, 1)
	go func() {
		l, err := t.ReadPassword(prompt)
		done <- result{l, err}
	}()
	select {
	case r := <-done:
		switch {
		case errors.Is(r.err, io.EOF):
			// Ctrl+C or Ctrl+D: the terminal printed no line end.
			fmt.Fprint(out, "\r\n")
			return "", abortedError{"admin init: aborted"}
		case r.err != nil:
			return "", errPasswordRead
		}
		return r.line, nil
	case <-ctx.Done():
		fmt.Fprint(out, "\r\n")
		return "", abortedError{"admin init: aborted"}
	}
}

// cmdAdminInit creates the two secret files of the emergency
// administrator. It prints their names and the settings, never a secret.
func cmdAdminInit(s *session, _ []string) error {
	dir, err := s.secretsDir("admin init")
	if err != nil {
		return err
	}
	hashPath, totpPath := filepath.Join(dir, adminHashName), filepath.Join(dir, adminTOTPName)
	for _, p := range []string{hashPath, totpPath} {
		if _, err := os.Lstat(p); err == nil {
			return fmt.Errorf("admin init: %s exists; it is never overwritten", p)
		}
	}
	pw, err := s.readAdminPassword()
	if err != nil {
		return fmt.Errorf("admin init: %w", err)
	}
	defer wipe(pw)
	hash, err := profile.HashPassword(pw, profile.DefaultArgon2)
	if err != nil {
		return fmt.Errorf("admin init: %w", err)
	}
	sec, err := totp.NewSecret()
	if err != nil {
		return fmt.Errorf("admin init: %w", err)
	}
	secText := []byte(totp.EncodeSecret(sec) + "\n")
	defer wipe(sec, secText)
	if err := createSecret(hashPath, []byte(hash.String()+"\n")); err != nil {
		return fmt.Errorf("admin init: %w", err)
	}
	if err := createSecret(totpPath, secText); err != nil {
		_ = os.Remove(hashPath) //nolint:errcheck // the file this command created
		return fmt.Errorf("admin init: %w", err)
	}
	out := s.out()
	fmt.Fprintf(out, "created %s\ncreated %s\n", hashPath, totpPath)
	fmt.Fprintf(out, "\n[web.admin]\nemergency_user = \"CHOOSE-A-NAME\"\nemergency_password_hash_file = %q\nemergency_totp_secret_file = %q\n", hashPath, totpPath)
	fmt.Fprintln(out, "\nSet these keys in the configuration and replace CHOOSE-A-NAME with the sign-in name, then reload aldap.")
	fmt.Fprintln(out, "Sign-in also needs a 2FA code: run \"aldapctl admin totp-show\" on this host and add the secret to an authenticator application.")
	return nil
}

// adminTOTPView is the answer of GET /v1/admin/totp.
type adminTOTPView struct {
	User   string `json:"user"`
	Secret string `json:"secret"`
	URI    string `json:"uri"`
}

// cmdAdminTOTPShow prints the 2FA secret of the emergency administrator.
// The daemon serves it on the IPC socket only.
func cmdAdminTOTPShow(s *session, _ []string) error {
	if s.o.conn.url != "" {
		return usagef("admin totp-show: works over the IPC socket only; run it on the host of aldap without --url")
	}
	c, err := s.client()
	if err != nil {
		return err
	}
	var v adminTOTPView
	if err := c.getJSON(s.ctx(), "/v1/admin/totp", &v); err != nil {
		var ae *apiError
		if errors.As(err, &ae) && ae.Status == 404 {
			return errors.New("admin totp-show: no emergency administrator is configured ([web.admin] emergency_*)")
		}
		return err
	}
	fmt.Fprintln(s.app.stderr, "aldapctl: warning: the next lines are a secret. Whoever sees them can produce the 2FA codes of the emergency administrator.")
	out := s.out()
	fmt.Fprintf(out, "user:    %s\nsecret:  %s\nuri:     %s\n", safeField(v.User), safeField(v.Secret), safeField(v.URI))
	fmt.Fprintln(out, "\nAdd the secret to an authenticator application (time-based, 6 digits, 30 seconds), then clear the screen.")
	return nil
}
