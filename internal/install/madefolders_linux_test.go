package install

import (
	"os"
	"path/filepath"
	"testing"
)

// Final Linux run, line 1: the folders ABA made for the app's files go
// with it once only the desktop's caches are in them; a folder that was
// there before, or holds anything else, stays.
func TestMadeFoldersGoWithTheApp(t *testing.T) {
	root := t.TempDir()
	note := filepath.Join(root, "made-folders")
	share := filepath.Join(root, "share") // there before
	os.MkdirAll(share, 0o755)
	apps := filepath.Join(share, "applications")
	icons := filepath.Join(share, "icons", "hicolor", "256x256", "apps")

	for _, dir := range []string{apps, icons} {
		made := missingFolders(dir)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		noteMadeFolders(note, made)
	}
	if got := readMadeFolders(note); len(got) != 5 {
		t.Fatalf("noted %v, want applications and the 4 icon folders", got)
	}
	os.WriteFile(filepath.Join(apps, "mimeinfo.cache"), []byte("[MIME Cache]\n"), 0o644)
	os.WriteFile(filepath.Join(share, "icons", "hicolor", "icon-theme.cache"), []byte{1, 2}, 0o644)

	removeMadeFolders(note)
	for _, d := range []string{apps, filepath.Join(share, "icons")} {
		if _, err := os.Lstat(d); err == nil {
			t.Errorf("%s left", d)
		}
	}
	if _, err := os.Lstat(share); err != nil {
		t.Fatal("the folder that was there before was taken")
	}
	if _, err := os.Lstat(note); err == nil {
		t.Error("the note stays with nothing in it")
	}

	// Made by ABA, but something else put a file in it since: it stays,
	// and so does everything above it.
	made := missingFolders(icons)
	os.MkdirAll(icons, 0o755)
	noteMadeFolders(note, made)
	os.WriteFile(filepath.Join(share, "icons", "hicolor", "256x256", "other.png"), []byte("x"), 0o644)
	removeMadeFolders(note)
	if _, err := os.Lstat(icons); err == nil {
		t.Error("the empty apps folder stays")
	}
	for _, d := range []string{filepath.Join(share, "icons", "hicolor", "256x256"), filepath.Join(share, "icons")} {
		if _, err := os.Lstat(d); err != nil {
			t.Errorf("%s taken, though it holds another file", d)
		}
	}
	// A mimeinfo.cache with entries in it is another program's.
	os.MkdirAll(apps, 0o755)
	noteMadeFolders(note, []string{apps})
	os.WriteFile(filepath.Join(apps, "mimeinfo.cache"), []byte("[MIME Cache]\ntext/plain=other.desktop;\n"), 0o644)
	removeMadeFolders(note)
	if _, err := os.Lstat(apps); err != nil {
		t.Error("a folder with another program's cache entries was taken")
	}
}
