package classify

import "testing"

func TestProgramOfItsOwn(t *testing.T) {
	for img, want := range map[string]bool{
		"/Users/me/Downloads/dlread":               true,
		"/private/tmp/t/updater14":                 true,
		"/Applications/Foo.app/Contents/MacOS/Foo": true,
		"/bin/cat":                  false,
		"/usr/bin/xargs":            false,
		"/bin/bash":                 false,
		"/opt/homebrew/bin/rsync":   false,
		"/opt/homebrew/bin/python3": false,
		"":                          false,
	} {
		if got := ProgramOfItsOwn(img); got != want {
			t.Errorf("ProgramOfItsOwn(%q) = %v, want %v", img, got, want)
		}
	}
}
