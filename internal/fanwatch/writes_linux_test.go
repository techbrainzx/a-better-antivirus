package fanwatch

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Another process writing a file in a watched folder, moving one in, and
// making a folder there and writing in it are each reported with the path;
// writes elsewhere are not.
func TestWrites(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root (fanotify)")
	}
	w, err := NewWrites()
	if err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	dir := filepath.Join(root, "plugins")
	other := filepath.Join(root, "other")
	os.MkdirAll(dir, 0o755)
	os.MkdirAll(other, 0o755)
	var mu sync.Mutex
	got := map[string]bool{}
	w.OnWrite = func(x Write) {
		mu.Lock()
		got[x.Path] = true
		mu.Unlock()
	}
	if errs := w.Sync([]string{dir}); len(errs) > 0 {
		t.Fatal(errs)
	}
	go w.Run()
	defer w.Close()
	sh := func(c string) {
		if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", c, err, out)
		}
	}
	sh("echo a > '" + dir + "/A.plugin.js'")
	sh("echo b > '" + other + "/B.plugin.js' && mv '" + other + "/B.plugin.js' '" + dir + "/'")
	sh("mkdir '" + dir + "/dev.x'")
	time.Sleep(200 * time.Millisecond) // (the new folder marked as its event comes in)
	sh("echo c > '" + dir + "/dev.x/index.js'")
	sh("echo d > '" + other + "/D.plugin.js'")
	want := []string{dir + "/A.plugin.js", dir + "/B.plugin.js", dir + "/dev.x", dir + "/dev.x/index.js"}
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := 0
		for _, p := range want {
			if got[p] {
				n++
			}
		}
		bad := got[other+"/D.plugin.js"]
		mu.Unlock()
		if bad {
			t.Fatalf("a write elsewhere reported: %v", got)
		}
		if n == len(want) {
			break
		}
		if time.Now().After(deadline) {
			mu.Lock()
			t.Fatalf("want %q, got %v", want, got)
		}
		time.Sleep(50 * time.Millisecond)
	}
}
