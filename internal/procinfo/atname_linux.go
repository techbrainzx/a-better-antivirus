package procinfo

// "At its name": for a program ABA's start record has no on-time look at
// (it was running already when ABA's service started, after a reboot's
// early daemons, an ABA update or a restart of the service; or ABA read
// its start late, see netrec.LateLook), whether its running file was the
// file at the name /proc gives, in ABA's own view of the disk, when ABA
// first could look. Used ONLY by the deleted-name rule (keepDeletedName's
// atStart): a program a routine update replaces while it runs keeps its
// package's name. It is no record of what the program started as: not its
// command line, folder or program file for anything else (RecordedExec,
// ExeChanged never see it).
//
// It can't be earned by a file that isn't at that name: a program held
// through a view of its own where it sits at another program's name, or
// already deleted and replaced when ABA looks, gets none.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

type atNameKey struct {
	pid uint32
	ct  int64
}

type atNameFile struct {
	image    string
	dev, ino uint64
}

var atNames = struct {
	sync.Mutex
	m     map[atNameKey]atNameFile
	added int
}{m: map[atNameKey]atNameFile{}}

// lookAtName: process pid's running file is the file at its name now, in
// ABA's view (the same check the start record makes, Exec.AtName).
func lookAtName(pid uint32) (atNameFile, bool) {
	link := fmt.Sprintf("/proc/%d/exe", pid)
	p, err := os.Readlink(link)
	if err != nil || strings.HasSuffix(p, " (deleted)") || !strings.HasPrefix(p, "/") {
		return atNameFile{}, false
	}
	var running, at unix.Stat_t
	if unix.Stat(link, &running) != nil || unix.Stat(p, &at) != nil || at.Dev != running.Dev || at.Ino != running.Ino {
		return atNameFile{}, false
	}
	return atNameFile{p, running.Dev, running.Ino}, true
}

// NoteAtName notes whether process pid runs the file at its name now (see
// above). For a start ABA read late; NoteRunningAtName does every process.
func NoteAtName(pid uint32) {
	f, ok := lookAtName(pid)
	if !ok {
		return
	}
	ct, err := CreateTime(pid)
	if err != nil {
		return
	}
	atNames.Lock()
	defer atNames.Unlock()
	atNames.m[atNameKey{pid, ct}] = f
	if atNames.added++; atNames.added >= 4096 {
		atNames.added = 0
		pruneAtNames()
	}
}

// NoteRunningAtName notes it for every process running now: when ABA's
// record of process starts begins, all of them are without an on-time look.
func NoteRunningAtName() {
	ents, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	for _, e := range ents {
		if n, err := strconv.ParseUint(e.Name(), 10, 32); err == nil && n > 0 {
			NoteAtName(uint32(n))
		}
	}
	atNames.Lock()
	pruneAtNames()
	atNames.Unlock()
}

// pruneAtNames forgets processes that have ended (locked).
func pruneAtNames() {
	for k := range atNames.m {
		if ct, err := CreateTime(k.pid); err != nil || ct != k.ct {
			delete(atNames.m, k)
		}
	}
}

// notedAtName: NoteAtName saw process pid's running file (dev/ino) at name.
func notedAtName(pid uint32, name string, running *unix.Stat_t) bool {
	ct, err := CreateTime(pid)
	if err != nil {
		return false
	}
	atNames.Lock()
	f, ok := atNames.m[atNameKey{pid, ct}]
	atNames.Unlock()
	return ok && f.image == name && f.dev == running.Dev && f.ino == running.Ino
}

// forgetAtNames is for tests.
func forgetAtNames() {
	atNames.Lock()
	atNames.m = map[atNameKey]atNameFile{}
	atNames.Unlock()
}

// NotedAtNameOf is what NoteAtName saw of the running process pid: the
// file it ran, at that name, when ABA first could look. For the record
// kept across a restart of the service (netrec's keep.go).
func NotedAtNameOf(pid uint32) (image string, dev, ino uint64, ok bool) {
	ct, err := CreateTime(pid)
	if err != nil {
		return "", 0, 0, false
	}
	atNames.Lock()
	f, ok := atNames.m[atNameKey{pid, ct}]
	atNames.Unlock()
	return f.image, f.dev, f.ino, ok
}

// RestoreAtName takes back, after a restart of ABA's service, that the
// running process pid's file (dev/ino) was seen at image before (by the
// start record, Exec.AtName, or NoteAtName): what the last run kept in
// ABA's own data folder, for this boot, for this very process (its PID and
// start; the caller matched them). Only while that same file still runs,
// under that name (deleted since or not): a running file can't be another
// one with the same numbers. ok says it was taken. Used only by the
// deleted-name rule, as NoteAtName is: a program a routine update replaced
// while it ran keeps its package's name across an ABA restart.
func RestoreAtName(pid uint32, image string, dev, ino uint64) bool {
	if image == "" || ino == 0 || !strings.HasPrefix(image, "/") {
		return false
	}
	link := fmt.Sprintf("/proc/%d/exe", pid)
	p, err := os.Readlink(link)
	if err != nil || strings.TrimSuffix(p, " (deleted)") != image {
		return false
	}
	var running unix.Stat_t
	if unix.Stat(link, &running) != nil || running.Dev != dev || running.Ino != ino {
		return false
	}
	ct, err := CreateTime(pid)
	if err != nil {
		return false
	}
	atNames.Lock()
	atNames.m[atNameKey{pid, ct}] = atNameFile{image, dev, ino}
	atNames.Unlock()
	return true
}
