package privacy

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// TestProxy_Texts: in proxy mode the notice and the register say that the
// password is not kept, name the records of 2FA and promise nothing about
// own passwords; the state of compliance has no item about them.
func TestProxy_Texts(t *testing.T) {
	t.Parallel()
	f := newFixture(t, ModeProxy)
	in := Inputs{Mode: ModeProxy, Controller: "Example Org", Contact: "privacy@example.org", Fields: sampleBasis().Fields,
		Recipients: sampleBasis().Recipients, GraceDays: 30, AnonymiseAfterDays: 1095, ChangeNoticeDays: 7}
	for _, c := range []struct {
		lang             string
		notice, register []string
		not              []string
	}{
		{LangEN, []string{"The password is not kept: the directory of the", "whether an authenticator app is connected", "then the authenticator app is deleted"},
			[]string{"People with accounts in the directory of the", "Only the people of the applications that need a 2FA code are counted", "the 2FA secret, the links for connecting 2FA and the sign-in counters", "Passwords of people are not kept"},
			[]string{"own password", "password history", "app password"}},
		{LangUK, []string{"Пароль не зберігається: під час кожного входу його перевіряє каталог організації", "чи підключено застосунок-автентифікатор", "потім видаляється застосунок-автентифікатор"},
			[]string{"Враховано лише людей застосунків, що вимагають 2FA-код", "секрет 2FA, посилання для підключення 2FA й лічильники входів", "Паролі людей не зберігаються"},
			[]string{"історія паролів", "Argon2"}},
	} {
		doc, err := render(c.lang, in, Texts{})
		if err != nil {
			t.Fatal(err)
		}
		reg, err := f.s.ExportRegister(context.Background(), c.lang, sampleAdmins, "anna_admin")
		if err != nil {
			t.Fatal(err)
		}
		for what, part := range map[string]struct {
			text string
			want []string
		}{"notice": {docText(doc), c.notice}, "register": {string(reg), c.register}} {
			for _, want := range part.want {
				if !strings.Contains(part.text, want) {
					t.Errorf("%s, %s: no %q in\n%s", what, c.lang, want, part.text)
				}
			}
			for _, not := range c.not {
				if strings.Contains(part.text, not) {
					t.Errorf("%s, %s: names %q", what, c.lang, not)
				}
			}
		}
	}
	list, err := f.s.Compliance(context.Background(), ComplianceBasis{})
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]string, 0, len(list))
	for _, it := range list {
		ids = append(ids, it.ID)
	}
	if want := []string{CheckController, CheckNotice, CheckTerms, CheckRegister, CheckRequests, CheckBackup, CheckBreaches, CheckRecipients, CheckRead, CheckLogs}; !slices.Equal(ids, want) {
		t.Errorf("compliance: %v, want %v", ids, want)
	}
}

// TestProxy_KeysOfModes: a text for one mode belongs to a key that every
// mode has, so that no mode reads a key that is not there.
func TestProxy_KeysOfModes(t *testing.T) {
	t.Parallel()
	for _, lang := range []string{LangEN, LangUK} {
		c, err := textsOf(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"notice.data_text", "notice.data_own", "notice.terms_grace", "register.terms_grace"} {
			if got := c.in(ModeProxy, key); got != key+"_proxy" || !c.has(key) {
				t.Errorf("%s: the text of %s in proxy is %s", lang, key, got)
			}
			if got := c.in(ModeVault, key); got != key {
				t.Errorf("%s: the text of %s in vault is %s", lang, key, got)
			}
		}
	}
}
