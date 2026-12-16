package paths

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestConcurrentPrivateFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "history")
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			if err := WritePrivateAtomic(p, bytes.Repeat([]byte{byte(i)}, 64000)); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	data, err := os.ReadFile(p)
	if err != nil || len(data) != 64000 || !bytes.Equal(data, bytes.Repeat(data[:1], len(data))) {
		t.Fatalf("partial output (%d bytes): %v", len(data), err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatalf("left temp files: %v (%v)", files, err)
	}
}

func TestPrivateFileReplaceFailureKeepsDestination(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "history")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	existing := filepath.Join(path, "previous")
	if err := os.WriteFile(existing, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := WritePrivateAtomic(path, []byte("replacement")); err == nil {
		t.Fatal("replaced an existing directory")
	}
	if old, err := os.ReadFile(existing); err != nil || string(old) != "original" {
		t.Fatal("lost original content", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("failed replacement left staging files", err)
	}
}
