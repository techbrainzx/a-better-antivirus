package procinfo

import (
	"os/exec"
	"slices"
	"testing"
	"time"
)

// What was seen of a process stays known while it runs (not only for
// recentFor after it was seen), and a process running from before the
// service started is known with its arguments once KeepSeen has looked.
// Test 2026-12-14: after two restarts of the service, a .command script that
// read a bait through cat was put down to cat alone.
func TestKeepSeenKeepsRunningProcesses(t *testing.T) {
	seen := exec.Command("/bin/sleep", "31")
	unseen := exec.Command("/bin/sleep", "32")
	for _, c := range []*exec.Cmd{seen, unseen} {
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		defer func(c *exec.Cmd) { c.Process.Kill(); c.Wait() }(c)
	}
	sp, up := uint32(seen.Process.Pid), uint32(unseen.Process.Pid)
	ct, err := CreateTime(sp)
	if err != nil {
		t.Fatal(err)
	}
	Remember(RecentProcess{PID: sp, Image: "/bin/sleep", Args: []string{"/bin/sleep", "31"}, Start: ct})
	recentMu.Lock()
	r := recent[sp]
	r.at = time.Now().Add(-recentFor - time.Minute) // seen long ago
	recent[sp] = r
	recentMu.Unlock()
	if _, ok := Recent(sp); ok {
		t.Fatal("test set-up: still recent")
	}
	snap, err := Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	KeepSeen(snap)
	if r, ok := Recent(sp); !ok || !slices.Equal(r.Args, []string{"/bin/sleep", "31"}) {
		t.Errorf("seen long ago, still running: %+v %v", r, ok)
	}
	if r, ok := Recent(up); !ok || !slices.Equal(r.Args, []string{"/bin/sleep", "32"}) || r.Start == 0 || r.Image == "" {
		t.Errorf("running, never seen: %+v %v", r, ok)
	}
}

// A process whose program's path can't be read (gone by now, or not ours to
// read) is looked up in what was seen (Recent), which takes the same lock:
// KeepSeen must not hold it then. Test 2026-12-14: right after the update
// from 0.12.3 the service deadlocked here and the bait watch stopped for
// good while Home still said it was on.
func TestKeepSeenWithAnUnreadableProgram(t *testing.T) {
	gone := uint32(99999)
	for ; gone < 99999+500; gone++ {
		if _, err := ImagePath(gone); err != nil {
			break
		}
	}
	done := make(chan struct{})
	go func() {
		KeepSeen(map[uint32]Entry{gone: {PID: gone, PPID: 1, Exe: "gone", CreateTime: 12345}})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("KeepSeen deadlocked on a program whose path can't be read")
	}
}
