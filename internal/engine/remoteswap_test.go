package engine

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// swapOps is remoteOps with command lines.
type swapOps struct {
	*remoteOps
	cmds map[uint32]string
}

func (o *swapOps) CommandLine(pid uint32) string { return o.cmds[pid] }

// Round 7 (the sixth re-check, item 3): an old start-up entry that runs a
// helper swapped in the session, or a script run through Python or a
// shell, counts as the session's, as the program itself swapped in does
// (round 6). A system program, or a file changed before the session,
// doesn't.
func TestSwappedHelperOrScriptIsTheSessions(t *testing.T) {
	defer func(f func(int64) time.Time) { remoteBorn = f }(remoteBorn)
	const readerPID, helperPID = 4321, 500
	home, python, helper, script, other := "/Users/bob", "/usr/bin/python3", "/Users/bob/Library/upd/helper", "/Users/bob/Library/upd/run.py", "/Users/bob/Library/upd/notes.txt"
	switch runtime.GOOS {
	case "linux":
		home = "/home/bob"
		helper, script, other = home+"/.local/upd/helper", home+"/.local/upd/run.py", home+"/.local/upd/notes.txt"
	case "windows":
		home = `C:\Users\bob`
		python = `C:\Windows\System32\cmd.exe`
		helper, script, other = home+`\AppData\Roaming\upd\helper.exe`, home+`\AppData\Roaming\upd\run.bat`, home+`\AppData\Roaming\upd\notes.txt`
	}
	_ = home
	crit := classify.Verdict{Tier: config.TierCritical}
	for _, c := range []struct {
		name    string
		reader  string // the reader's command line
		changed string // the file changed in the session ("": none)
		before  bool   // ... changed before the session instead
		want    bool
	}{
		{name: "a helper above a system reader swapped in the session", reader: python, changed: helper, want: true},
		{name: "a script run through an interpreter, swapped in the session", reader: python + " " + script, changed: script, want: true},
		{name: "a script named by --file=", reader: python + " --file=" + script, changed: script, want: true},
		{name: "the helper changed before the session", reader: python, changed: helper, before: true},
		{name: "a file on its command line changed before the session", reader: python + " " + script, changed: script, before: true},
		{name: "nothing changed", reader: python + " " + other},
		{name: "the system program itself changed (an update)", reader: python, changed: python},
	} {
		t.Run(c.name, func(t *testing.T) {
			e, ro, _ := remoteEngine(t, false, anyDeskIn)
			o := &swapOps{remoteOps: ro, cmds: map[uint32]string{readerPID: c.reader, helperPID: helper}}
			e.Ops = o
			since := time.Now().Add(-3 * time.Hour)
			e.mu.Lock()
			e.remote.since["anydesk"] = since
			e.mu.Unlock()
			o.images[readerPID] = python
			o.images[helperPID] = helper
			o.parents[readerPID] = []procinfo.Ancestor{{PID: helperPID, Image: helper, CreateTime: helperPID * 10}}
			// Both started long after the session ended, by an entry there before it.
			remoteBorn = func(ct int64) time.Time { return since.Add(2 * time.Hour) }
			e.mu.Lock()
			e.remote.hooks.StartupEntries = func(img string) []StartupEntry {
				if img == helper {
					return []StartupEntry{{Claimed: since.Add(-time.Hour), FirstSeen: since.Add(-time.Hour)}}
				}
				return nil
			}
			e.remote.hooks.ImageChanged = func(img string) time.Time {
				if c.changed != "" && strings.EqualFold(img, c.changed) {
					if c.before {
						return since.Add(-time.Hour)
					}
					return since.Add(5 * time.Minute)
				}
				return time.Time{}
			}
			e.remote.looked = map[string]time.Time{"anydesk": since.Add(time.Second)}
			e.mu.Unlock()
			e.NoteRemote(nil, since.Add(10*time.Minute))
			e.mu.Lock()
			h := e.remote.held["anydesk"]
			h.until = since.Add(13 * time.Minute)
			e.remote.held["anydesk"] = h
			e.mu.Unlock()
			p := e.outrightInSession(crit, readerPID, 0, "read", false)
			if (p != nil) != c.want {
				t.Fatalf("counted as the session's: %v, want %v", p != nil, c.want)
			}
		})
	}
}
