package install

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

// The bait places an install puts in place are for the service and
// administrators alone, and so is a copy an older install left readable by
// everyone, once ABA has been set up (or its service started) again.
func TestListsAreAdminOnly(t *testing.T) {
	real, err := os.ReadFile(filepath.Join("..", "baits", baits.PlacesFileName))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	self := filepath.Join(dir, "download", "aba")
	os.MkdirAll(filepath.Dir(self), 0o755)
	os.WriteFile(filepath.Join(filepath.Dir(self), baits.PlacesFileName), real, 0o644)
	dst := filepath.Join(dir, "program", baits.PlacesFileName)
	placesDst = func() string { return dst }
	loadPlaces = func() error { return nil }
	t.Cleanup(func() { placesDst, loadPlaces = baits.PlacesFile, baits.LoadPlaces })

	if err := installPlaces(self); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != string(real) {
		t.Fatal("the installed bait places aren't the ones that came with the program")
	}
	adminOnly(t, dst)
	if _, err := os.Stat(dst + ".new"); !os.IsNotExist(err) {
		t.Errorf("a half-written copy was left behind: %v", err)
	}

	// An older install's copy, readable by everyone, and one a package left.
	old := filepath.Join(dir, "old", baits.PlacesFileName)
	os.MkdirAll(filepath.Dir(old), 0o755)
	os.WriteFile(old, real, 0o644)
	keep := listCopies
	listCopies = []func() []string{func() []string { return []string{old, filepath.Join(dir, "none.txt")} }}
	t.Cleanup(func() { listCopies = keep })
	if errs := LockLists(); len(errs) > 0 {
		t.Fatal(errs)
	}
	adminOnly(t, old)
}

// WriteList replaces a list in place and leaves the new copy closed too.
func TestWriteListReplaces(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "miner-pools.txt")
	os.WriteFile(dst, []byte("old\n"), 0o644)
	if err := WriteList(dst, []byte("new\n")); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dst); string(b) != "new\n" {
		t.Fatalf("got %q", b)
	}
	adminOnly(t, dst)
}

func TestConcurrentListReplacement(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "list.txt")
	start := make(chan struct{})
	done := make(chan error, 6)
	for range cap(done) {
		go func() {
			<-start
			done <- WriteList(dst, []byte("complete\n"))
		}()
	}
	close(start)
	for range cap(done) {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != "complete\n" {
		t.Fatalf("final list: %q, %v", b, err)
	}
	adminOnly(t, dst)
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatalf("unexpected leftovers: %v, %v", files, err)
	}
}
