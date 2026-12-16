package procinfo

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// A slow lookup that finishes after the caller has moved on still has
// to release the file. Use only our own temporary file without delete
// sharing, so we can observe its lifetime without inspecting any process.
func TestLateFileQueryReleasesItsCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe")
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.CREATE_NEW, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	_, ok := queryFile(h, func(windows.Handle) string { <-release; return "done" })
	err = os.Remove(path)
	close(release)
	if ok || err == nil {
		t.Fatalf("lookup didn't time out with ownership retained: ok=%v, remove=%v", ok, err)
	}
	until := time.Now().Add(3 * time.Second)
	for {
		err := os.Remove(path)
		if err == nil {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("file stayed open after the late response: %v", err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestFileQueryPanicReleasesCopy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "probe")
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.CREATE_NEW, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := queryFile(h, func(windows.Handle) string { panic("fixture") }); ok || v != "" {
		t.Fatalf("invented an answer %q", v)
	}
	if err := os.Remove(path); err != nil {
		t.Fatalf("the failed worker kept the file open: %v", err)
	}
}
