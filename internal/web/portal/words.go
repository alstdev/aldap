package portal

import (
	_ "embed"
	"strings"
)

// wordsFile is the word list of the password generator (SPEC §18.6):
// 7 776 English words of three to nine small Latin letters, one a line,
// in alphabetical order. The list was written for this project and is
// under the license of the project.
//
//go:embed words.txt
var wordsFile string

// wordList is the list as the «New password» pages carry it: the words
// with a space between them.
var wordList = strings.Join(strings.Fields(wordsFile), " ")
