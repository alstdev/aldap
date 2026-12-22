package ui

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"aldap/internal/web/core"
)

// TestCatalogs_PasswordNames: the catalogs have every name of the password
// of the directory the settings offer (SPEC §40.4), each in every form,
// and no product name among them.
func TestCatalogs_PasswordNames(t *testing.T) {
	t.Parallel()
	want := slices.Sorted(slices.Values(core.PasswordNames))
	for _, lang := range Langs {
		c := bundle(t).Catalog(lang)
		if got := c.PasswordNames(); !slices.Equal(got, want) {
			t.Errorf("%s: names %v, want %v", lang, got, want)
		}
		seen := map[string]string{}
		for _, name := range want {
			for _, f := range passwordForms {
				text := c.T("password_name." + name + "." + f[1])
				if text == "" || strings.ContainsAny(text, "{}⟦") {
					t.Errorf("%s: %s.%s = %q", lang, name, f[1], text)
				}
				for _, product := range []string{"Windows", "Active Directory", "Exchange", "Microsoft", "LDAP", "ALDAP"} {
					if strings.Contains(strings.ToLower(text), strings.ToLower(product)) {
						t.Errorf("%s: %s.%s names a product: %q", lang, name, f[1], text)
					}
				}
			}
			text := c.T("password_name." + name + ".name")
			if other, ok := seen[text]; ok {
				t.Errorf("%s: %s and %s read the same: %q", lang, name, other, text)
			}
			seen[text] = name
		}
	}
}

// TestCatalog_NamePassword: every text with the name of the password of
// the directory takes the chosen one in the form of its placeholder; no
// choice or an unknown one is «work password», and a value never becomes
// a placeholder.
func TestCatalog_NamePassword(t *testing.T) {
	t.Parallel()
	b := bundle(t)
	uk, en := b.Catalog(LangUK), b.Catalog(LangEN)
	for _, tc := range []struct{ got, want string }{
		{uk.T("portal.applink.password.hint"), "Ваш робочий пароль."},
		{uk.NamePassword("").T("portal.applink.password.hint"), "Ваш робочий пароль."},
		{uk.NamePassword("nothing").T("portal.applink.password.hint"), "Ваш робочий пароль."},
		{uk.NamePassword("computer").T("portal.applink.password.hint"), "Ваш пароль від компʼютера."},
		{uk.NamePassword("computer").T("portal.signin.password.hint"), "Пароль, який ви створили тут. Пароль від компʼютера не підійде."},
		{uk.NamePassword("vpn").T("portal.new.note.work"), "Він має відрізнятися від вашого пароля від VPN."},
		{uk.NamePassword("mail").T("portal.account.password.work"), "Ви входите з паролем від робочої пошти і кодом 2FA."},
		{en.NamePassword("wifi").T("portal.applink.password.hint"), "Your work Wi-Fi password."},
		{en.NamePassword("mail").T("portal.account.lock.directory", "until", "{password}"), "Sign-in with your work email password is locked until {password}."},
	} {
		if tc.got != tc.want {
			t.Errorf("got  %q\nwant %q", tc.got, tc.want)
		}
	}
	// The catalog of the bundle itself keeps its name.
	if got := uk.T("portal.applink.password.hint"); got != "Ваш робочий пароль." {
		t.Errorf("after the other names: %q", got)
	}
}

// oldNames match the names a person met for the passwords before one name
// was chosen for each (SPEC §40.4, TESTING.md 413): they are in no text of
// the user page. The password a person created is told by the word «here».
var oldNames = map[string]*regexp.Regexp{
	LangUK: regexp.MustCompile(`(?i)основн\S+ парол|власн\S+ парол|кабінет|акаунт|парол\S+ (сервера )?каталог|пароля компʼютера|теперішн\S+ робоч|пароль ALDAP|цій сторінці\. Він окремий`),
	LangEN: regexp.MustCompile(`(?i)main password|own password|(password of|with) the directory|directory password|your computer password|current work password|ALDAP password`),
}

// TestCatalogs_PasswordsOfThePage is TESTING.md 413: no text of the user
// page has a name of a password that is not one of those of §40.4.
func TestCatalogs_PasswordsOfThePage(t *testing.T) {
	t.Parallel()
	for _, lang := range Langs {
		c := bundle(t).Catalog(lang)
		for _, key := range c.Keys() {
			if !strings.HasPrefix(key, "portal.") {
				continue
			}
			texts := []string{c.texts[key]}
			if forms, ok := c.plurals[key]; ok {
				texts = mapValues(forms)
			}
			for _, text := range texts {
				if m := oldNames[lang].FindString(text); m != "" {
					t.Errorf("%s: %s names a password %q: %q", lang, key, m, text)
				}
			}
		}
	}
}

// productName matches the name of the product in the texts of the user
// page. The person has no use for it; the pages show it nowhere. (The two
// sentences of the data processing notice that have it are not in the
// catalogs but in internal/privacy/text.)
var productName = regexp.MustCompile(`(?i)aldap`)

// TestCatalogs_NoProductName: no text of the user page names the product.
func TestCatalogs_NoProductName(t *testing.T) {
	t.Parallel()
	for _, lang := range Langs {
		c := bundle(t).Catalog(lang)
		for _, key := range c.Keys() {
			if text := c.texts[key]; strings.HasPrefix(key, "portal.") && productName.MatchString(text) {
				t.Errorf("%s: %s = %q", lang, key, text)
			}
		}
	}
}
