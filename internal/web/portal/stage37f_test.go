package portal

import (
	"net/http"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// hintOf cuts the element with the id out of a page: its text; false
// without the element.
func hintOf(body, id string) (string, bool) {
	_, rest, ok := strings.Cut(body, `<span class="hint" id="`+id+`">`)
	text, _, _ := strings.Cut(rest, "</span>")
	return text, ok
}

// TestSignIn_PasswordHint is TESTING.md 411: the hint under the password
// follows the state of the core, in both languages and with every name of
// the password of the directory, and is the same for a refused sign-in.
func TestSignIn_PasswordHint(t *testing.T) {
	t.Parallel()
	const (
		either = "Уже маєте пароль Insigno? Введіть його. Ще\u00a0ні? Введіть {}."
		here   = "Пароль Insigno, який ви створили тут. Пароль від компʼютера не підійде."
	)
	for name, tc := range map[string]struct {
		info   core.PortalInfo
		uk, en string
	}{
		"own passwords": {core.PortalInfo{OwnPasswords: true, DirectoryPassword: "computer"}, here,
			"The Insigno password you created here. Your computer password does not work."},
		"transition": {core.PortalInfo{OwnPasswords: true, Transition: true, DirectoryPassword: "work"},
			strings.ReplaceAll(either, "{}", "робочий пароль"), "Already have an Insigno password? Enter it. Not\u00a0yet? Enter your work password."},
		"2FA codes": {core.PortalInfo{OwnPasswords: true, DirectoryCode: true, DirectoryPassword: "mail"},
			strings.ReplaceAll(either, "{}", "пароль від робочої пошти"), "Already have an Insigno password? Enter it. Not\u00a0yet? Enter your work email password."},
		"transition with 2FA codes": {core.PortalInfo{OwnPasswords: true, Transition: true, DirectoryCode: true, DirectoryPassword: "vpn"},
			strings.ReplaceAll(either, "{}", "пароль від VPN"), "Already have an Insigno password? Enter it. Not\u00a0yet? Enter your VPN password."},
		"directory only": {core.PortalInfo{DirectoryCode: true, DirectoryPassword: "remote_desktop"},
			"Ваш пароль від віддаленого робочого стола.", "Your remote desktop password."},
		"directory only, 2FA window": {core.PortalInfo{DirectoryCode: true, SelfEnroll: true, DirectoryPassword: "wifi"},
			"Ваш пароль від робочого Wi-Fi.", "Your work Wi-Fi password."},
		"own directory": {core.PortalInfo{OwnPasswords: true, Standalone: true},
			"Пароль Insigno: пароль вашого робочого облікового запису.", "Your Insigno password: the password of your work account."},
	} {
		for lang, want := range map[string]string{"uk": tc.uk, "en": tc.en} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.setInfo(func(i *core.PortalInfo) {
				i.OwnPasswords, i.Transition, i.DirectoryCode, i.SelfEnroll = tc.info.OwnPasswords, tc.info.Transition, tc.info.DirectoryCode, tc.info.SelfEnroll
				i.Standalone, i.DirectoryPassword = tc.info.Standalone, tc.info.DirectoryPassword
			})
			if got, _ := hintOf(e.get(pathSignIn).body, "p-hint"); got != want {
				t.Errorf("%s, %s: %q, want %q", name, lang, got, want)
			}
			for _, user := range []string{testUser, "nobody"} {
				r := e.post(pathSignIn, signInForm(user, "wrong"))
				if got, _ := hintOf(r.body, "p-hint"); got != want || r.Code != http.StatusUnauthorized {
					t.Errorf("%s, %s, refused for %s: %d %q", name, lang, user, r.Code, got)
				}
			}
		}
	}
}

// TestUsernameHint is TESTING.md 415 and 416: the pages without a session
// show the chosen hint, never an example of a name; without a hint there
// is no element and no reference to one; an own text is text, whatever is
// in it.
func TestUsernameHint(t *testing.T) {
	t.Parallel()
	own := map[string]string{"uk": `Номер <b>перепустки</b> & "ще"`, "en": "The number <i>on</i> your badge"}
	for hint, want := range map[string]map[string]string{
		core.HintComputer: {"uk": "Те саме, що й для робочого компʼютера", "en": "The same one as for your work computer"},
		core.HintSupport:  {"uk": "Імʼя, яке вам дала ІТ-підтримка", "en": "The name IT support gave you"},
		core.HintApps:     {"uk": "Те саме, що й в інших робочих застосунках", "en": "The same one as in your other work applications"},
		core.HintNone:     {},
		core.HintCustom:   {"uk": "Номер &lt;b&gt;перепустки&lt;/b&gt; &amp; &#34;ще&#34;", "en": "The number &lt;i&gt;on&lt;/i&gt; your badge"},
		// A core of an older version sends none.
		"": {"uk": "Імʼя, яке вам дала ІТ-підтримка", "en": "The name IT support gave you"},
	} {
		for _, lang := range []string{"uk", "en"} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.setInfo(func(i *core.PortalInfo) {
				i.UsernameHint, i.OwnPasswords, i.DirectoryCode = hint, true, true
				if hint == core.HintCustom {
					i.UsernameHintText = own
				}
			})
			for _, path := range []string{pathSignIn, pathLink, pathAppLink} {
				body := e.get(path).body
				got, shown := hintOf(body, "u-hint")
				if got != want[lang] || shown != (want[lang] != "") {
					t.Errorf("%s, %s, %s: %q, want %q", hint, lang, path, got, want[lang])
				}
				if refers := strings.Contains(body, `aria-describedby="u-hint"`); refers != shown {
					t.Errorf("%s, %s, %s: the field refers to the hint: %v, the hint is shown: %v", hint, lang, path, refers, shown)
				}
				if strings.Contains(body, "j.smith") {
					t.Errorf("%s, %s, %s: the page shows an example of a name", hint, lang, path)
				}
			}
		}
	}
}

// TestApps_WhichPasswords is TESTING.md 414: under each application the
// person reads which other password it takes from them now, and the
// revocation says what still works after it.
func TestApps_WhichPasswords(t *testing.T) {
	t.Parallel()
	until := testNow.AddDate(0, 0, 20)
	set := testNow.AddDate(0, -1, 0)
	for name, tc := range map[string]struct {
		app          core.PortalAppPassword
		note, revoke string
		args         []any
	}{
		"own password":         {core.PortalAppPassword{Main: core.MainOwn}, "portal.apps.also", "portal.apps.revoke.also", nil},
		"directory for a time": {core.PortalAppPassword{Main: core.MainDirectory, MainUntil: &until, RevokedUntil: &until}, "portal.apps.directory", "portal.apps.revoke.directory", []any{"day"}},
		"no own password yet":  {core.PortalAppPassword{Main: core.MainMissing, Only: true}, "portal.apps.missing", "portal.apps.revoke.only", nil},
		"back to the directory after it": {core.PortalAppPassword{Only: true, RevokedUntil: &until},
			"portal.apps.only", "portal.apps.revoke.directory", []any{"day"}},
		"only its own":           {core.PortalAppPassword{Only: true}, "portal.apps.only", "portal.apps.revoke.only", nil},
		"older core, other also": {core.PortalAppPassword{}, "portal.apps.also", "portal.apps.revoke.also", nil},
	} {
		for _, lang := range []string{"uk", "en"} {
			e := newEnv(t)
			e.lang = langHeader[lang]
			e.setInfo(func(i *core.PortalInfo) { i.DirectoryPassword = "computer" })
			e.signIn()
			a := tc.app
			a.Profile, a.Title, a.Mode, a.Set = "chat", "Team chat", core.AppGenerated, &set
			e.core.mu.Lock()
			e.core.account.AppPasswords = []core.PortalAppPassword{a}
			e.core.mu.Unlock()
			cat := e.h.Renderer().Bundle().Catalog(lang).NamePassword("computer")
			args := []any{}
			if tc.args != nil {
				args = []any{"day", cat.Day(until, testNow)}
			}
			body := e.get(pathHome).body
			if want := cat.T(tc.note, args...); !strings.Contains(body, want) {
				t.Errorf("%s, %s: the account lacks %q", name, lang, want)
			}
			for _, other := range []string{"portal.apps.also", "portal.apps.missing", "portal.apps.only"} {
				if other != tc.note && strings.Contains(body, cat.T(other)) {
					t.Errorf("%s, %s: the account also says %q", name, lang, cat.T(other))
				}
			}
			body = e.get(pathAppPasswordRevoke + "?profile=chat").body
			if want := cat.T(tc.revoke, args...); !strings.Contains(body, want) {
				t.Errorf("%s, %s: the revocation lacks %q", name, lang, want)
			}
		}
	}
}
