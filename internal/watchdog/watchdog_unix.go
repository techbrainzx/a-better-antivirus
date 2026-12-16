//go:build linux || darwin

package watchdog

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// shQuote is s as one word for the shell.
func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// checkScript is the check, in the shell: running tells whether the service
// is running (a shell condition), notify shows the message (in $msg), and
// installed is a file that's there while the check is (it says nothing once
// uninstalling took it away, while it waited).
func checkScript(running, notify, installed string) string {
	return `# A Better Antivirus: the "ABA isn't running" check. Run as you (no
# administrator rights) when you log in and every 2 minutes, by the system's
# own scheduler, so it works even if ABA's programs are gone. It only reads
# the service's state and shows a message (once per stop, again each hour it
# stays off): it changes nothing but its own note that it said so.
prog=` + shQuote(paths.InstalledService()) + `
# Your own private folder for the note (never a shared one like /tmp).
d="${XDG_RUNTIME_DIR:-${TMPDIR:-}}"
[ -n "$d" ] || d=$(getconf DARWIN_USER_TEMP_DIR 2>/dev/null)
[ -d "$d" ] || d="$HOME"
said="$d/.aba-check-said-$(id -u)"
problem() {
	if [ ! -x "$prog" ]; then echo "can't run: its program is gone ($prog). Another antivirus may have removed it"; return; fi
	` + running + ` || echo "isn't running"
}
p=$(problem)
if [ -z "$p" ]; then rm -f "$said"; exit 0; fi
# Said already for this stop, within the hour: once is enough.
if [ -f "$said" ] && [ ! -L "$said" ] && [ -n "$(find "$said" -mmin -60 2>/dev/null)" ]; then exit 0; fi
sleep ` + fmt.Sprint(recheck) + `; p=$(problem)
[ -n "$p" ] || exit 0
[ -e ` + shQuote(installed) + ` ] || exit 0
rm -f "$said"; : > "$said"
msg="Its background service (` + paths.ServiceDisplayName + `) $p. If you didn't do this on purpose, install ABA again: it repairs ABA and keeps your settings. If you can't, ask whoever looks after this ` + "computer" + `."
echo "` + Message + ` $msg" >&2
` + notify + `
exit 0 # (said in the log above even where no desktop shows notifications)
`
}

func writeIfChanged(p string, b []byte, mode os.FileMode) error {
	if old, err := os.ReadFile(p); err == nil && bytes.Equal(old, b) {
		return os.Chmod(p, mode)
	}
	// A temporary file of its own: the installer's setup and the service
	// that just started both put these files back at the same moment after
	// an update, and with one shared name one's rename found the file gone
	// (test 2026-12-14, 0.12.3 to 0.14: "Stopped warning" failed until the
	// next health check).
	f, err := os.CreateTemp(filepath.Dir(p), filepath.Base(p)+".new-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		os.Chown(tmp, 0, 0)
		err = os.Chmod(tmp, mode)
	}
	if err == nil {
		err = os.Rename(tmp, p)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}
