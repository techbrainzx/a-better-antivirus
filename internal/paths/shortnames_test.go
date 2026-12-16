package paths

import (
	"strings"
	"testing"
)

// A made-up C: with short names (the Windows default): what exists, and each
// part's short name.
var fakeDisk = map[string]string{ // long path -> its short name
	`C:\Users`:                                                                        "",
	`C:\Users\Administrator`:                                                          "ADMINI~1",
	`C:\Users\Administrator\AppData`:                                                  "",
	`C:\Users\Administrator\AppData\Local`:                                            "",
	`C:\Users\Administrator\AppData\Local\Google`:                                     "",
	`C:\Users\Administrator\AppData\Local\Google\Chrome`:                              "",
	`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data`:                    "USERDA~1",
	`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default`:            "",
	`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\Login Data`: "LOGIND~1",
}

// fakeLong is GetLongPathName on fakeDisk: the whole path must exist.
func fakeLong(gone map[string]bool) func(string) string {
	return func(p string) string {
		parts := strings.Split(p, `\`)
		cur := parts[0]
		for _, x := range parts[1:] {
			found := false
			for l, sh := range fakeDisk {
				if gone[l] || !strings.EqualFold(l[:max(0, strings.LastIndexByte(l, '\\'))], cur) {
					continue
				}
				if base := l[strings.LastIndexByte(l, '\\')+1:]; strings.EqualFold(base, x) || (sh != "" && strings.EqualFold(sh, x)) {
					cur, found = l, true
					break
				}
			}
			if !found {
				return p
			}
		}
		return cur
	}
}

func fakeShort(prefix string) string { return fakeDisk[prefix] }

func TestLongNameSpellsOutEveryMix(t *testing.T) {
	want := `C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\Login Data`
	var memo shortMemo
	none := memo.get
	for _, in := range []string{
		want,
		`C:\Users\ADMINI~1\AppData\Local\Google\Chrome\USERDA~1\Default\LOGIND~1`,
		`C:\Users\Administrator\AppData\Local\Google\Chrome\USERDA~1\Default\Login Data`,
		`C:\Users\ADMINI~1\AppData\Local\Google\Chrome\User Data\Default\Login Data`,
		`c:\users\admini~1\appdata\local\google\chrome\userda~1\default\logind~1`,
	} {
		if got := longName(in, fakeLong(nil), none); !strings.EqualFold(got, want) {
			t.Errorf("%s -> %s", in, got)
		}
	}
	// (a name with "~" in it that is its long name stays as it is)
	if got := longName(`C:\Users\Administrator\~$notes.docx`, fakeLong(nil), none); got != `C:\Users\Administrator\~$notes.docx` {
		t.Errorf("got %s", got)
	}
}

// A file deleted by its short name is gone when the report is looked at:
// its folders are still spelled out, and its own name comes from what was
// remembered of it while it was there.
func TestLongNameOfAGoneFile(t *testing.T) {
	gone := map[string]bool{`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\Login Data`: true}
	var memo shortMemo
	in := `C:\Users\ADMINI~1\AppData\Local\Google\Chrome\USERDA~1\Default\LOGIND~1`
	if got := longName(in, fakeLong(gone), memo.get); got != `C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\LOGIND~1` {
		t.Errorf("not remembered: %s", got)
	}
	memo.remember(`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\Login Data`, fakeShort)
	if got := longName(in, fakeLong(gone), memo.get); got != `C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default\Login Data` {
		t.Errorf("remembered: %s", got)
	}
}

func TestSpellingsOfAWatchedFolder(t *testing.T) {
	got := spellings(`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default`, fakeShort)
	want := []string{
		`C:\Users\Administrator\AppData\Local\Google\Chrome\User Data\Default`,
		`C:\Users\Administrator\AppData\Local\Google\Chrome\USERDA~1\Default`,
		`C:\Users\ADMINI~1\AppData\Local\Google\Chrome\User Data\Default`,
		`C:\Users\ADMINI~1\AppData\Local\Google\Chrome\USERDA~1\Default`,
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s", strings.Join(got, "\n"))
	}
	// (no short names: one spelling; many: capped)
	if got := spellings(`C:\a\b`, func(string) string { return "" }); len(got) != 1 {
		t.Errorf("%v", got)
	}
	if got := spellings(`C:\aaaaaaaaa\bbbbbbbbb\ccccccccc\ddddddddd\eeeeeeeee\fffffffff`, func(p string) string { return "X~1" }); len(got) != maxSpellings || got[0] != `C:\aaaaaaaaa\bbbbbbbbb\ccccccccc\ddddddddd\eeeeeeeee\fffffffff` {
		t.Errorf("%d %v", len(got), got[:1])
	}
}
