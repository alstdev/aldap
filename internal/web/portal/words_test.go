package portal

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

// TestWordList_Properties: the word list of the generator has exactly
// 7 776 different words of three to nine small Latin letters, in
// alphabetical order (SPEC §18.6). No word differs from another one only
// by a final «s».
func TestWordList_Properties(t *testing.T) {
	lines := strings.Split(strings.TrimSuffix(wordsFile, "\n"), "\n")
	if len(lines) != 7776 {
		t.Fatalf("%d words, want 7776", len(lines))
	}
	word := regexp.MustCompile(`^[a-z]{3,9}$`)
	seen := make(map[string]bool, len(lines))
	for i, w := range lines {
		if !word.MatchString(w) {
			t.Errorf("line %d: %q is not three to nine small Latin letters", i+1, w)
		}
		if seen[w] {
			t.Errorf("line %d: %q is repeated", i+1, w)
		}
		seen[w] = true
	}
	if !sort.StringsAreSorted(lines) {
		t.Error("the words are not in alphabetical order")
	}
	// Words that read as the same word twice; these two are different
	// words.
	twins := map[string]bool{"discuss": true, "news": true}
	for _, w := range lines {
		if strings.HasSuffix(w, "s") && seen[strings.TrimSuffix(w, "s")] && !twins[w] {
			t.Errorf("%q and %q are both in the list", strings.TrimSuffix(w, "s"), w)
		}
	}
	if got := strings.Split(wordList, " "); len(got) != len(lines) || got[0] != lines[0] || got[len(got)-1] != lines[len(lines)-1] {
		t.Errorf("the list of the pages has %d words", len(got))
	}
}
