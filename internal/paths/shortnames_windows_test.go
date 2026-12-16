package paths

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Real 8.3 short names (C: makes them by default; a volume without them is
// skipped, said in the log): a path in any mix of short and long parts is
// made long, a file deleted since by what RememberShort noted, and the
// fast watch's spellings of the folder include the short one.
func TestShortNamesOnThisVolume(t *testing.T) {
	base := Long(t.TempDir())
	dir := filepath.Join(base, "Chrome Profile Data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "Login Data")
	if err := os.WriteFile(file, []byte("not a secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	shDir, shFile := shortPart(dir), shortPart(file)
	if shDir == "" || strings.EqualFold(shDir, "Chrome Profile Data") || shFile == "" || strings.EqualFold(shFile, "Login Data") {
		t.Skipf("no 8.3 short names on this volume (fsutil 8dot3name query %s): the short-name check is skipped", base[:2])
	}
	for _, in := range []string{
		filepath.Join(base, shDir, shFile),
		filepath.Join(base, shDir, "Login Data"),
		filepath.Join(dir, shFile),
		strings.ToLower(filepath.Join(base, shDir, shFile)),
	} {
		if got := LongName(in); !strings.EqualFold(got, file) {
			t.Errorf("LongName(%s) = %s", in, got)
		}
	}
	sp := Spellings(dir)
	found := false
	for _, s := range sp {
		found = found || strings.EqualFold(s, filepath.Join(base, shDir))
	}
	if !found || !strings.EqualFold(sp[0], dir) {
		t.Errorf("spellings %v", sp)
	}
	RememberShort(file)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if got := LongName(filepath.Join(base, shDir, shFile)); !strings.EqualFold(got, file) {
		t.Errorf("gone: %s", got)
	}
}
