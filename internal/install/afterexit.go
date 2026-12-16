package install

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// What finishes an uninstall on Windows once the programs it couldn't delete
// (the aba.exe doing the uninstalling, the app that asked for it) have
// exited: a hidden cmd.exe (see finishAfterExit in install_windows.go). The
// command lines are made here, where tests on any system can check them.
//
// Test run 3 (B16): the helper of ABA 0.12 and earlier runs
// `rmdir /s /q <install folder>` about once a second for 15 minutes, until
// the folder is gone. A file it can't delete (an old aba.exe an update
// renamed, still running) keeps it going, and every pass deletes whatever
// else is there: a new install's files too. Now the uninstall deletes what it
// can itself, gives each file still in use a name of its own (see
// leftoverName), and the helper deletes only those names and the folders
// left empty: it can't touch a file a new install puts there, whatever it is
// called. It also stops as soon as a new aba.exe is there, and `aba install`
// stops any helper still running, an older version's included
// (isPendingDelete).

// leftoverName is the name a file still in use is given at uninstall: one
// nothing else is ever called (name.old-<time>). A file that has one already
// (an old copy an update moved aside: aba.exe.old-<time>) keeps it.
func leftoverName(p string, now time.Time) string {
	base := p[strings.LastIndexAny(p, `\/`)+1:] // (a Windows path, also in tests elsewhere)
	if strings.Contains(strings.ToLower(base), ".old-") {
		return p
	}
	return fmt.Sprintf("%s.old-%d", p, now.UnixNano())
}

// cmdUnsafe are characters a path in the helper's cmd.exe command line can't
// have: it would end the quoted path or mean something to cmd. Program Files
// never has them.
const cmdUnsafe = `"%&|<>^!`

// maxCmdLine is cmd.exe's limit on a command line, less a margin.
const maxCmdLine = 8000

// afterExitCmdLine is the helper's command line: about once a second, for a
// quarter of an hour (the window may wait on "Press Enter to close"), it
// deletes files (the leftovers, each by its own name) and then the folders
// in dirs (deepest first: only an empty folder goes), and stops when the
// files are gone, or when dir has an aba.exe again (a new install: what's
// left is that install's to delete, see copyInto). exe is the program's file
// name in dir (aba.exe).
func afterExitCmdLine(dir, exe string, files, dirs []string) (string, error) {
	if len(files) == 0 {
		return "", errors.New("nothing to wait for")
	}
	for _, p := range append(append([]string{dir, exe}, files...), dirs...) {
		if strings.ContainsAny(p, cmdUnsafe) {
			return "", fmt.Errorf("not deleting %s that way: unexpected characters in the path", p)
		}
	}
	q := func(p string) string { return `"` + p + `"` }
	var del, rmdir, gone []string
	for _, f := range files {
		del = append(del, q(f))
		gone = append(gone, "if not exist "+q(f))
	}
	for _, d := range dirs {
		rmdir = append(rmdir, "rmdir "+q(d)+" 2>nul")
	}
	// (Each "if" in brackets: cmd would run what follows "&" only if it held.)
	line := `cmd.exe /d /v:off /c "for /l %i in (1,1,900) do @(ping -n 2 127.0.0.1 >nul` +
		` & (if exist ` + q(strings.TrimRight(dir, `\`)+`\`+exe) + ` exit)` +
		` & del /f /q ` + strings.Join(del, " ") + ` 2>nul`
	if len(rmdir) > 0 {
		line += ` & ` + strings.Join(rmdir, " & ")
	}
	line += ` & (` + strings.Join(gone, " ") + ` exit))"`
	if len(line) > maxCmdLine {
		return "", errors.New("too many files left for one command line")
	}
	return line, nil
}

// isPendingDelete reports whether cmdline (a cmd.exe's) is the helper an
// uninstall left to delete dir: this version's (afterExitCmdLine) or an
// older one's (`rmdir /s /q "<dir>"` in a loop).
func isPendingDelete(cmdline, dir string) bool {
	l := strings.ToLower(cmdline)
	d := strings.ToLower(strings.TrimRight(dir, `\/`))
	if d == "" || !strings.Contains(l, "for /l") || !strings.Contains(l, "rmdir ") {
		return false
	}
	// The folder itself, in quotes, or a path in it.
	return strings.Contains(l, `"`+d+`"`) || strings.Contains(l, `"`+d+`\`)
}
