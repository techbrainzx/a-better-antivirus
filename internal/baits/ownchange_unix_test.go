//go:build !windows

package baits

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Round 4 (U02 N1): every change ABA itself makes to a bait's attributes,
// times or contents is told before and after (OwnChange), so the service's
// backup check takes it as ABA's, file by file.
func TestOwnChangeTold(t *testing.T) {
	p := filepath.Join(t.TempDir(), "Login Data")
	if err := os.WriteFile(p, []byte("x"), 0o666); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, 0o666)
	var before, after []string
	OwnChange = func(path string) func() {
		before = append(before, path)
		return func() { after = append(after, path) }
	}
	t.Cleanup(func() { OwnChange = nil })
	fs := &bfs{}
	fs.ownedBy(p)
	fs.setTimes(p, time.Time{}, time.Now().Add(-time.Hour), time.Now())
	fs.rewrite(p, []byte("y"))
	fs.setHidden(p, true)
	fs.setHidden(p, false)
	if len(before) < 3 || len(before) != len(after) {
		t.Fatalf("told before %v, after %v", before, after)
	}
}
