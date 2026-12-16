package eswatch

import (
	"strings"
	"testing"
	"time"
)

// Lines as eslogger writes them (trimmed: the real ones carry stat blocks
// and much more for every file and process).
const (
	openLine  = `{"action_type":1,"process":{"signing_id":"com.apple.cat","tty":{"path":"/dev/ttys003"},"ppid":53300,"codesigning_flags":637606673,"start_time":"2026-11-21T12:09:22.075857Z","is_platform_binary":true,"audit_token":{"euid":501,"pid":53306},"team_id":null,"executable":{"path":"/bin/cat"}},"event_type":10,"time":"2026-11-21T12:09:22.076352006Z","event":{"open":{"fflag":1,"file":{"path_truncated":false,"path":"/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"}}}}`
	writeLine = `{"process":{"audit_token":{"euid":0,"pid":1},"executable":{"path":"/x"}},"event_type":10,"time":"2026-11-21T12:09:22Z","event":{"open":{"fflag":2,"file":{"path":"/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"}}}}`
	cloneLine = `{"process":{"audit_token":{"euid":501,"pid":700},"ppid":1,"executable":{"path":"/System/Library/PrivateFrameworks/DesktopServicesPriv.framework/Versions/A/Resources/DesktopServicesHelper"},"is_platform_binary":true},"event_type":61,"time":"2026-11-21T12:09:22Z","event":{"clone":{"source":{"path":"/Users/a/Documents/passwords.txt"},"target_dir":{"path":"/tmp/x"},"target_name":"passwords.txt"}}}`
	linkLine  = `{"process":{"audit_token":{"euid":501,"pid":800},"executable":{"path":"/bin/ln"}},"event_type":19,"time":"2026-11-21T12:09:22Z","event":{"link":{"source":{"path":"/Users/a/Documents/passwords.txt"},"target_dir":{"path":"/tmp"},"target_filename":"p"}}}`
	execLine  = `{"process":{"audit_token":{"euid":501,"pid":900},"executable":{"path":"/bin/zsh"}},"event_type":9,"time":"2026-11-21T12:09:22Z","event":{"exec":{"args":["/bin/sh","-c","cat x"],"cwd":{"path":"/Users/a"},"fds":[{"fdtype":6,"fd":0,"pipe":{"pipe_id":4}}],"target":{"audit_token":{"euid":501,"pid":900},"ppid":899,"executable":{"path":"/bin/sh"},"is_platform_binary":true,"codesigning_flags":637606673,"tty":{"path":"/dev/ttys003"}}}}}`
)

func collect(t *testing.T, baits []string, lines ...string) ([]Event, []Exec) {
	t.Helper()
	w := New()
	w.Sync(baits)
	for k := range w.added {
		w.added[k] = time.Time{} // baits since long before these lines
	}
	var evs []Event
	var execs []Exec
	w.OnEvent = func(e Event) { evs = append(evs, e) }
	w.OnExec = func(x Exec) { execs = append(execs, x) }
	w.read(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	return evs, execs
}

func TestReadsAndWrites(t *testing.T) {
	bait := "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"
	evs, _ := collect(t, []string{bait}, openLine, writeLine)
	// The read, and the open that only writes: that one is what ransomware
	// and wipers do to a file, reported as a write.
	if len(evs) != 2 || evs[1].Op != Write || evs[1].Path != bait || evs[1].Proc.PID != 1 {
		t.Fatalf("want the read and the write, got %+v", evs)
	}
	e := evs[0]
	if e.Op != Read || e.Path != bait || e.Proc.PID != 53306 || e.Proc.PPID != 53300 || e.Proc.Image != "/bin/cat" ||
		!e.Proc.Platform || e.Proc.UID != 501 || e.Proc.TTY != "/dev/ttys003" || e.At.IsZero() {
		t.Errorf("%+v", e)
	}
}

// /Users is a firmlink to /System/Volumes/Data/Users: the same file named
// the second way is the bait. (Its case is the disk's: macOS hands eslogger
// the name on disk, whatever spelling the opener used.)
func TestReadThroughTheDataVolume(t *testing.T) {
	bait := "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"
	line := strings.Replace(openLine, `"path":"/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"`, `"path":"/System/Volumes/Data/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"`, 1)
	evs, _ := collect(t, []string{bait}, line)
	if len(evs) != 1 || evs[0].Op != Read || evs[0].Path != bait {
		t.Fatalf("%+v", evs)
	}
	if onDataVolume("/System/Volumes/Data") != "/System/Volumes/Data" || onDataVolume("/System/Volumes/DataX/a") != "/System/Volumes/DataX/a" {
		t.Error("only the volume's own prefix, then a folder")
	}
}

func TestCopiesAndLinks(t *testing.T) {
	bait := "/Users/a/Documents/passwords.txt"
	evs, _ := collect(t, []string{bait}, cloneLine, linkLine)
	if len(evs) != 2 {
		t.Fatalf("%+v", evs)
	}
	if evs[0].Op != Read || evs[0].Kind != "clone" || !IsFinderCopier(evs[0].Proc) {
		t.Errorf("clone: %+v", evs[0])
	}
	if evs[1].Op != Link || evs[1].Alias != "/tmp/p" {
		t.Errorf("link: %+v", evs[1])
	}
	// A file that isn't a bait is never reported.
	if evs, _ := collect(t, []string{"/Users/a/other.txt"}, cloneLine, linkLine, openLine); len(evs) != 0 {
		t.Errorf("not a bait: %+v", evs)
	}
}

func TestExec(t *testing.T) {
	_, execs := collect(t, nil, execLine)
	if len(execs) != 1 {
		t.Fatalf("%+v", execs)
	}
	x := execs[0]
	if x.Proc.PID != 900 || x.Proc.PPID != 899 || x.Proc.Image != "/bin/sh" || x.Cwd != "/Users/a" || len(x.Args) != 3 || x.Stdin != "" {
		t.Errorf("%+v", x)
	}
}

func TestFinderLogLine(t *testing.T) {
	f := &FinderLog{senders: map[uint32]Sender{}}
	f.line([]byte(`{"eventMessage":"TCC RESULT: [sess=1 pid=1 uid:501,auid:501] ACCESS GRANTED","timestamp":"2026-11-21 06:02:30.167123-0700"}`))
	if s := f.Suspects(); len(s) != 1 || s[0].PID != 1 || s[0].Image != "/sbin/launchd" {
		t.Errorf("%+v", s)
	}
}

func TestAliasFollowsWatchSet(t *testing.T) {
	w := New()
	const path = "/Users/a/Test.txt"
	const alias = "/tmp/other"
	w.Sync([]string{path})
	w.AddAlias(alias, path)
	w.Sync([]string{strings.ToLower(path)})
	if !w.Watching(alias) {
		t.Fatal("lost a retained bait's alias")
	}
	w.Sync(nil)
	if w.Watching(alias) {
		t.Fatal("removed bait's alias is still watched")
	}
	w.AddAlias(alias, path)
	if w.Watching(alias) {
		t.Fatal("late link event revived a removed bait")
	}
}

func TestAlias(t *testing.T) {
	w := New()
	w.Sync([]string{"/Users/a/Documents/passwords.txt"})
	w.added["/users/a/documents/passwords.txt"] = time.Time{}
	w.AddAlias("/tmp/P", "/Users/a/Documents/passwords.txt")
	var evs []Event
	w.OnEvent = func(e Event) { evs = append(evs, e) }
	w.read(strings.NewReader(`{"process":{"audit_token":{"euid":501,"pid":801},"executable":{"path":"/bin/cat"}},"event_type":10,"time":"2026-11-21T12:09:22Z","event":{"open":{"fflag":1,"file":{"path":"/tmp/P"}}}}` + "\n"))
	if len(evs) != 1 || evs[0].Path != "/Users/a/Documents/passwords.txt" || evs[0].Alias != "/tmp/P" || evs[0].Op != Read {
		t.Fatalf("%+v", evs)
	}
	// Removing the second name isn't deleting the bait.
	evs = nil
	w.read(strings.NewReader(`{"process":{"audit_token":{"euid":501,"pid":802},"executable":{"path":"/bin/rm"}},"event_type":32,"time":"2026-11-21T12:09:23Z","event":{"unlink":{"target":{"path":"/tmp/P"}}}}` + "\n"))
	if len(evs) != 0 || w.Watching("/tmp/P") {
		t.Fatalf("removing the link: %+v, still watched: %v", evs, w.Watching("/tmp/P"))
	}
}

// What happened to a file before it became a bait (its own program writing
// it, just before `aba bait add --file`) isn't reported when eslogger tells
// of it a moment later; what happens after is.
func TestBeforeItWasABait(t *testing.T) {
	bait := "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"
	w := New()
	w.Sync([]string{bait})
	k := strings.ToLower(bait)
	added := w.added[k] // now, with the monotonic clock
	at := func(d time.Duration) Event {
		return Event{Path: bait, At: added.Round(0).Add(d), Got: time.Now()}
	}
	if !w.before(at(-time.Second)) {
		t.Error("a write a second before it became a bait, heard of just now, was judged")
	}
	if w.before(at(time.Millisecond)) {
		t.Error("an open after it became a bait was skipped")
	}
	if w.before(at(-time.Minute)) {
		t.Error("an open a minute before (a clock set back?) was skipped")
	}
	// Heard of long after the file became a bait: judged, whatever the clock says.
	old := Event{Path: bait, At: added.Round(0).Add(-time.Second), Got: added.Add(time.Minute)}
	if w.before(old) {
		t.Error("an event heard of a minute after the file became a bait was skipped")
	}
	// Through eslogger's lines: the write from before is dropped, the read after isn't.
	w.added[k] = time.Now()
	var evs []Event
	w.OnEvent = func(e Event) { evs = append(evs, e) }
	stamp := func(line string, d time.Duration) string {
		return strings.Replace(line, `"time":"2026-11-21T12:09:22Z"`, `"time":"`+w.added[k].Add(d).UTC().Format(time.RFC3339Nano)+`"`, 1)
	}
	read := strings.Replace(openLine, `"time":"2026-11-21T12:09:22.076352006Z"`, `"time":"2026-11-21T12:09:22Z"`, 1)
	w.read(strings.NewReader(stamp(writeLine, -time.Second) + "\n" + stamp(read, 100*time.Millisecond) + "\n"))
	if len(evs) != 1 || evs[0].Op != Read {
		t.Fatalf("want only the read after it became a bait, got %+v", evs)
	}
	// Synced again (another bait added): the time stays the first one.
	first := w.added[k]
	w.Sync([]string{bait, "/Users/a/x"})
	if !w.added[k].Equal(first) {
		t.Error("a bait's time was reset by a later sync")
	}
}

// Fork and exit events keep ABA's record of which process started which:
// the new process with the one that started it (original_ppid stays when
// it's handed to launchd), and the ending one with when.
func TestForkAndExit(t *testing.T) {
	w := New()
	var forks []Process
	var exits []Process
	var exitAt []time.Time
	w.OnFork = func(p Process) { forks = append(forks, p) }
	w.OnExit = func(p Process, at time.Time) { exits = append(exits, p); exitAt = append(exitAt, at) }
	w.read(strings.NewReader(
		`{"process":{"audit_token":{"euid":501,"pid":900},"ppid":899,"executable":{"path":"/bin/bash"},"start_time":"2026-12-09T10:00:00.000000Z"},"event_type":11,"time":"2026-12-09T10:00:05.000000Z","event":{"fork":{"child":{"audit_token":{"euid":501,"pid":901},"ppid":900,"original_ppid":900,"executable":{"path":"/bin/bash"},"start_time":"2026-12-09T10:00:05.000000Z"}}}}` + "\n" +
			`{"process":{"audit_token":{"euid":501,"pid":901},"ppid":1,"original_ppid":900,"executable":{"path":"/usr/bin/python3"},"start_time":"2026-12-09T10:00:05.000000Z"},"event_type":15,"time":"2026-12-09T10:01:00.000000Z","event":{"exit":{"stat":0}}}` + "\n"))
	if len(forks) != 1 || forks[0].PID != 901 || forks[0].OrigPPID != 900 || forks[0].Started.IsZero() {
		t.Fatalf("forks: %+v", forks)
	}
	if len(exits) != 1 || exits[0].PID != 901 || exits[0].PPID != 1 || exits[0].OrigPPID != 900 || !exitAt[0].Equal(time.Date(2026, 12, 9, 10, 1, 0, 0, time.UTC)) {
		t.Fatalf("exits: %+v %v", exits, exitAt)
	}
}

// Changes under a watched prefix (a wallet's app bundle) are handed to
// OnChange: a write, a rename into it, a new file; nothing else, and
// nothing next to it.
func TestChanges(t *testing.T) {
	w := New()
	w.SyncChanges([]string{"/Applications/Exodus.app"})
	var got []Event
	w.OnChange = func(e Event) { got = append(got, e) }
	lines := []string{
		`{"process":{"audit_token":{"euid":501,"pid":10},"executable":{"path":"/tmp/x"}},"event_type":10,"time":"2026-12-09T12:00:00Z","event":{"open":{"fflag":3,"file":{"path":"/Applications/Exodus.app/Contents/Resources/app.asar"}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":11},"executable":{"path":"/bin/mv"}},"event_type":25,"time":"2026-12-09T12:00:00Z","event":{"rename":{"source":{"path":"/tmp/new.asar"},"destination_type":0,"destination":{"existing_file":{"path":"/Applications/Exodus.app/Contents/Resources/app.asar"}}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":12},"executable":{"path":"/tmp/y"}},"event_type":13,"time":"2026-12-09T12:00:00Z","event":{"create":{"destination_type":1,"destination":{"new_path":{"dir":{"path":"/Applications/Exodus.app/Contents/Frameworks"},"filename":"evil.dylib"}}}}}`,
		// Read only; and a file in a look-alike folder: not changes.
		`{"process":{"audit_token":{"euid":501,"pid":13},"executable":{"path":"/tmp/z"}},"event_type":10,"time":"2026-12-09T12:00:00Z","event":{"open":{"fflag":1,"file":{"path":"/Applications/Exodus.app/Contents/Resources/app.asar"}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":14},"executable":{"path":"/tmp/z"}},"event_type":10,"time":"2026-12-09T12:00:00Z","event":{"open":{"fflag":2,"file":{"path":"/Applications/Exodus.app2/x"}}}}`,
	}
	w.read(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if got[0].Proc.PID != 10 || got[1].Kind != "rename" || got[1].Alias != "/tmp/new.asar" || got[2].Path != "/Applications/Exodus.app/Contents/Frameworks/evil.dylib" {
		t.Errorf("%+v", got)
	}
}
