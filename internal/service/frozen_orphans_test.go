package service

import (
	"errors"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestFrozenForAGoneCatchIsLetGo(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 30, 0, 0, time.UTC)
	gone := map[string]bool{"a-gone": true, "b-gone": true}
	frozen := []config.FrozenProcess{
		{PID: 1, AlertID: "a-gone", Since: now.Add(-10 * time.Minute)}, // its catch is gone: let go
		{PID: 2, AlertID: "a-here", Since: now.Add(-10 * time.Minute)}, // its catch is there
		{PID: 3, AlertID: "b-gone", Since: now.Add(-30 * time.Second)}, // just frozen: the file may be on its way
		{PID: 4, AlertID: "", Since: now.Add(-time.Hour)},              // no alert ID: left as it is
	}
	keep, orphans := orphanFrozen(frozen, now, func(id string) bool { return gone[id] })
	if len(orphans) != 1 || orphans[0].PID != 1 {
		t.Fatalf("orphans = %+v, want only pid 1", orphans)
	}
	if len(keep) != 3 || keep[0].PID != 2 || keep[1].PID != 3 || keep[2].PID != 4 {
		t.Fatalf("keep = %+v, want pids 2, 3, 4", keep)
	}
}

// Mac night 2026-12-10 ("2 processes frozen" for processes that seemed long
// gone): a frozen record is dropped once its process is gone or its number
// is another process's (its start differs). One recorded without its start
// must still run the same program: a number used again after a restart is
// never taken for it.
func TestStillFrozen(t *testing.T) {
	running := map[uint32]struct {
		ct    int64
		image string
	}{694: {ct: 500, image: "/bin/zsh"}, 695: {ct: 501, image: "/usr/libexec/trustd"}}
	alive := func(pid uint32, ct int64) bool {
		p, ok := running[pid]
		return ok && (ct == 0 || ct == p.ct)
	}
	image := func(pid uint32) (string, error) {
		if p, ok := running[pid]; ok {
			return p.image, nil
		}
		return "", errors.New("gone")
	}
	for _, c := range []struct {
		f    config.FrozenProcess
		want bool
	}{
		{config.FrozenProcess{PID: 694, CreateTime: 500, Image: "/bin/zsh"}, true},
		{config.FrozenProcess{PID: 694, CreateTime: 400, Image: "/bin/zsh"}, false}, // its number, another start
		{config.FrozenProcess{PID: 700, CreateTime: 500, Image: "/bin/zsh"}, false}, // gone
		{config.FrozenProcess{PID: 694, Image: "/bin/zsh"}, true},                   // no start on record, same program
		{config.FrozenProcess{PID: 695, Image: "/bin/zsh"}, false},                  // no start on record, another program now
		{config.FrozenProcess{PID: 695}, true},                                      // nothing to tell by: kept, as before
	} {
		if got := stillFrozen(c.f, alive, image); got != c.want {
			t.Errorf("%+v: %v, want %v", c.f, got, c.want)
		}
	}
	if n := frozenNames([]config.FrozenProcess{{PID: 694, Image: "/bin/zsh"}, {PID: 5724, Image: "/bin/zsh"}}); n != "zsh (pid 694), zsh (pid 5724)" {
		t.Errorf("names %q", n)
	}
}
