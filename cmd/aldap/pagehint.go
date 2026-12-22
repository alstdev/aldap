package main

// This file: the own hint under the user name of the user page (SPEC
// §40.5). Everybody sees it before the sign-in, so its words are compared
// with the names of the accounts in the directory copy: a match is told to
// the administrator who saves the text and needs a confirmation, and for a
// text of the configuration file the overview warns without the name. No
// name found here goes to a log, an event or a notification.

import (
	"slices"
	"strings"
	"unicode"

	"aldap/internal/api"
	"aldap/internal/config"
	"aldap/internal/vault"
	"aldap/internal/vdir"
)

// DirectoryPassword implements webapi.Panel. While the store cannot be
// read the name of the configuration file applies.
func (c *controller) DirectoryPassword() string {
	d := c.daemon()
	if v := d.state.vault; v != nil && v.twofa != nil {
		if page, err := v.twofa.Page(); err == nil {
			return page.DirectoryPasswordName
		}
	}
	return directoryPasswordName(d.cfg)
}

// checkHintNames refuses an own hint of page with a word that names an
// account and is not among the confirmed ones.
func (d *daemon) checkHintNames(page vault.Page, confirmed []string) error {
	names := d.accountsNamedIn(page.UsernameHintUK, page.UsernameHintEN)
	if !slices.ContainsFunc(names, func(n string) bool { return !slices.Contains(confirmed, n) }) {
		return nil
	}
	return &api.HintNamesError{Names: names}
}

// fileHintNamesAccount reports an own hint in force with a text of the
// configuration file that names an account. A text kept in the store was
// confirmed when it was saved.
func (d *daemon) fileHintNamesAccount() bool {
	v := d.state.vault
	if v == nil || v.twofa == nil || !d.cfg.GroupExists(config.GroupPortal) {
		return false
	}
	page, err := v.twofa.Page()
	if err != nil {
		return false
	}
	file := pageSettings(d.cfg)
	var texts []string
	if page.UsernameHintUK == file.UsernameHintUK {
		texts = append(texts, page.UsernameHintUK)
	}
	if page.UsernameHintEN == file.UsernameHintEN {
		texts = append(texts, page.UsernameHintEN)
	}
	return len(d.accountsNamedIn(texts...)) > 0
}

// accountsNamedIn returns the words of the texts that are the sign-in
// name, the UPN or the mail address of an account of the directory copy,
// in lower case, each once. Without a copy there is nothing to compare
// with.
func (d *daemon) accountsNamedIn(texts ...string) []string {
	var out []string
	for _, text := range texts {
		for _, word := range hintWords(text) {
			if !slices.Contains(out, word) && d.namesAccount(word) {
				out = append(out, word)
			}
		}
	}
	return out
}

// hintWords splits a text into the words that can be a name: without the
// punctuation around them, and also the part after DOMAIN\ alone.
func hintWords(text string) []string {
	var out []string
	add := func(w string) {
		w = strings.TrimFunc(w, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' && r != '$' })
		if w != "" {
			out = append(out, w)
		}
	}
	for _, w := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(",;:/|()[]<>«»“”„\"=", r) }) {
		add(w)
		if i := strings.LastIndex(w, `\`); i >= 0 {
			add(w[i+1:])
		}
	}
	return out
}

// namesAccount reports whether word is the sign-in name, the UPN or the
// mail address of an account of any copy.
func (d *daemon) namesAccount(word string) bool {
	if x := d.state.vault.ownIndex(); x != nil {
		return len(x.byName[word]) > 0
	}
	for _, sp := range d.profiles {
		if sp.cache == nil || sp.cache.replica == nil {
			continue
		}
		data, _, ok := sp.cache.replica.Current()
		if !ok {
			continue
		}
		if len(vdir.ReplicaAccountsNamed(data, word, word)) > 0 || len(vdir.ReplicaAccountsWithMail(data, word)) > 0 {
			return true
		}
	}
	return len(d.portalSelection(nil, selectionNamed(word))) > 0
}
