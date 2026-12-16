package procinfo

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestParseCSString(t *testing.T) {
	b := make([]byte, 8+64+1)
	s := "EQHXZ8M8AV"
	binary.BigEndian.PutUint32(b[4:], uint32(8+len(s)+1))
	copy(b[8:], s)
	if got := parseCSString(b); got != s {
		t.Fatalf("%q", got)
	}
	if parseCSString(b[:4]) != "" {
		t.Fatal("short")
	}
}

// The kernel's account of this test's own code, and none for a process
// that isn't the one that started at the time given (its PID reused).
func TestCodeOfThisProcess(t *testing.T) {
	pid := uint32(os.Getpid())
	ct, err := CreateTime(pid)
	if err != nil {
		t.Fatal(err)
	}
	c := CodeOf(pid, ct)
	if !c.Known || c.Flags&1 == 0 {
		t.Fatalf("this process: %+v", c)
	}
	t.Logf("kernel: %+v", c)
	if c.CDHash != "" && len(c.CDHash) != 40 {
		t.Fatalf("fingerprint: %q", c.CDHash)
	}
	if c := CodeOf(pid, ct+1); c.Known {
		t.Fatalf("another start time was taken for this process: %+v", c)
	}
	Remember(RecentProcess{PID: pid, Image: "/x", Start: ct + 1, Signing: true, CDHash: "aa", CSFlags: 1})
	defer func() { recentMu.Lock(); delete(recent, pid); recentMu.Unlock() }()
	if c := CodeOf(pid, ct+1); !c.Known || c.CDHash != "aa" {
		t.Fatalf("the watcher's report of that process: %+v", c)
	}
	if c := CodeOf(pid, ct+2); c.Known {
		t.Fatalf("a report of another start time was taken: %+v", c)
	}
}
