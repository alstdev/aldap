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

	"github.com/charmbracelet/bubbles/cursor"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"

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

// secretPrompt is a one-line prompt that does not show what is typed.
type secretPrompt struct {
	input textinput.Model
	done  bool
}

func (m secretPrompt) Init() tea.Cmd { return nil }

func (m secretPrompt) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if k, ok := msg.(tea.KeyMsg); ok {
		switch k.Type { //nolint:exhaustive // every other key edits the line
		case tea.KeyEnter:
			m.done = true
			return m, tea.Quit
		case tea.KeyCtrlC, tea.KeyEsc:
			return m, tea.Quit
		}
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m secretPrompt) View() string {
	if m.done {
		return m.input.Prompt + "\n"
	}
	return m.input.View()
}

func newSecretPrompt(prompt string) secretPrompt {
	ti := textinput.New()
	ti.Prompt = prompt
	ti.EchoMode = textinput.EchoNone
	ti.CharLimit = adminPasswordMax
	// A steady cursor: no blink timer running behind the prompt.
	ti.Cursor.SetMode(cursor.CursorStatic)
	ti.Focus()
	return secretPrompt{input: ti}
}

// askSecret reads one line from the terminal without showing it.
func askSecret(ctx context.Context, prompt string, out io.Writer) (string, error) {
	res, err := tea.NewProgram(newSecretPrompt(prompt), tea.WithContext(ctx), tea.WithOutput(out)).Run()
	if err != nil {
		return "", errPasswordRead
	}
	m, ok := res.(secretPrompt)
	if !ok || !m.done {
		return "", abortedError{"admin init: aborted"}
	}
	return m.input.Value(), nil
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
