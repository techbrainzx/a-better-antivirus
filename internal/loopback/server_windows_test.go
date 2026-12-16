package loopback

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// logOpens logs the file server's opens of f, and returns how many.
func logOpens(t *testing.T, when, f string) int {
	t.Helper()
	opens, err := ServerOpens(f)
	if err != nil {
		t.Logf("server's opens %s: can't be read: %v", when, err)
		return -1
	}
	t.Logf("server's opens %s: %d", when, len(opens))
	for _, o := range opens {
		t.Logf("  open %d %q by %q", o.ID, o.Path, o.User)
	}
	return len(opens)
}

// The real file server: a file of this PC's read through \\localhost\C$ is
// in the server's list of open files (by its local path, for this account,
// from this PC), and NetFileClose takes it off the list. What the reader's
// own handle does afterwards is logged, not asserted (the test's first run:
// it still read; whether the share client opened the file again on the
// server, or answered from its cache, is what the log says). Needs an
// administrator and the Server service (its C$ share). Run with -v.
func TestServerOpensAndClose(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "bait.db")
	content := []byte("SQLite format 3\x00 a fake profile's passwords, long enough to read in two pieces")
	if err := os.WriteFile(f, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if len(f) < 3 || f[1] != ':' {
		t.Skip("not on a drive:", f)
	}
	unc := `\\localhost\` + strings.ToUpper(f[:1]) + `$` + f[2:]
	r, err := os.Open(unc)
	if err != nil {
		t.Skipf("no admin share here (%v)", err)
	}
	defer r.Close()
	buf := make([]byte, 4)
	if _, err := r.Read(buf); err != nil {
		t.Fatal(err)
	}
	opens, err := ServerOpens(f)
	if err != nil {
		t.Skipf("the server's list needs an administrator: %v", err)
	}
	logOpens(t, "after the reader's first read", f)
	hs := Holders(f, opens, Sessions(), Current(), strings.EqualFold)
	t.Logf("holders: %+v", hs)
	if len(hs) != 1 || !hs[0].Here || len(hs[0].From) != 0 {
		t.Fatalf("holders of %s: %+v (opens %+v)", f, hs, opens)
	}
	if err := CloseServerOpen(hs[0].ID); err != nil {
		t.Fatal(err)
	}
	if n := logOpens(t, "right after NetFileClose", f); n != 0 {
		t.Errorf("NetFileClose left %d open(s) in the server's list", n)
	}
	time.Sleep(300 * time.Millisecond)
	logOpens(t, "300 ms later", f)
	// The reader reads again: from the start (maybe from its cache), then
	// further on (a part it never read).
	r.Seek(0, 0)
	n, err := r.Read(buf)
	t.Logf("the reader's read from the start: %d bytes %q, err %v", n, buf[:n], err)
	logOpens(t, "after that read", f)
	far := make([]byte, 8)
	n, err = r.ReadAt(far, int64(len(content)-8))
	t.Logf("the reader's read further on: %d bytes %q, err %v", n, far[:n], err)
	_, serr := r.Stat()
	t.Logf("the reader asks the file's size: err %v", serr)
	if logOpens(t, "after the reader's later reads", f) > 0 {
		t.Log("REOPENED: the share client opened the file on the server again by itself")
	}
}
