package svcctl

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func sumOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// 2026-12-16, the owner's Mac: `sudo aba update` from v0.12.3 to beta.56
// put miner-pools.txt in Contents/MacOS (v0.12's place for it), codesign
// refused the bundle and the update rolled back.
func TestTidyProgramDirMovesTheOldPoolsListOut(t *testing.T) {
	macos, support := t.TempDir(), t.TempDir()
	list := []byte("pool.example\n")
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(macos, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("famsvc", []byte("program"))
	write("miner-pools.txt", list)
	write("miner-pools.txt.new-ABC", list) // an interrupted copy
	write("famsvc.old-123", []byte("old program"))
	write("aba", []byte("the first version's second copy"))
	dst := filepath.Join(support, "miner-pools.txt")
	done, err := tidyProgramDir(macos, "famsvc", []leftover{{"miner-pools.txt", dst, sumOf(list)}})
	if err != nil {
		t.Fatal(err)
	}
	left, _ := os.ReadDir(macos)
	if len(left) != 1 || left[0].Name() != "famsvc" {
		t.Errorf("left in Contents/MacOS: %v (done: %v)", left, done)
	}
	if b, err := os.ReadFile(dst); err != nil || string(b) != string(list) {
		t.Errorf("the list wasn't moved to the support folder: %q, %v", b, err)
	}
	if fi, err := os.Stat(dst); err == nil && fi.Mode().Perm() != 0o600 {
		t.Errorf("moved list mode %o, want 600", fi.Mode().Perm())
	}
	if !slices.Contains(done, "moved miner-pools.txt to "+dst) {
		t.Errorf("done: %v", done)
	}
}

func TestTidyProgramDirDropsAListItCantVouchFor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		existing bool // a list is in the support folder already
		sum      string
	}{
		{"another version's list", false, sumOf([]byte("something else"))},
		{"one there already", true, sumOf([]byte("old list\n"))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			macos, support := t.TempDir(), t.TempDir()
			os.WriteFile(filepath.Join(macos, "famsvc"), []byte("program"), 0o755)
			os.WriteFile(filepath.Join(macos, "miner-pools.txt"), []byte("old list\n"), 0o644)
			dst := filepath.Join(support, "miner-pools.txt")
			if tc.existing {
				os.WriteFile(dst, []byte("current list\n"), 0o600)
			}
			if _, err := tidyProgramDir(macos, "famsvc", []leftover{{"miner-pools.txt", dst, tc.sum}}); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(macos, "miner-pools.txt")); err == nil {
				t.Error("the stray list is still in Contents/MacOS")
			}
			b, err := os.ReadFile(dst)
			switch {
			case tc.existing && string(b) != "current list\n":
				t.Errorf("the list already there was replaced: %q", b)
			case !tc.existing && err == nil:
				t.Errorf("a list that isn't this version's was moved in: %q", b)
			}
		})
	}
}

func TestTidyProgramDirLeavesTheProgramAndFolders(t *testing.T) {
	macos := t.TempDir()
	os.WriteFile(filepath.Join(macos, "famsvc"), []byte("program"), 0o755)
	os.Mkdir(filepath.Join(macos, "sub"), 0o755)
	done, err := tidyProgramDir(macos, "famsvc", nil)
	if err != nil || len(done) != 0 {
		t.Fatalf("done %v, err %v", done, err)
	}
	if _, err := os.Stat(filepath.Join(macos, "famsvc")); err != nil {
		t.Fatal("the program went")
	}
}
