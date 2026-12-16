package notify

// On Linux a notification is closed by the ID the desktop's notification
// service gave it, which only the `aba notify` that showed it heard: each
// one with a tag writes "<tag> <id>" to a small file of the person's own
// (notesFile, in their runtime folder, gone at sign-out), and Withdraw
// closes the ones of its alert and crosses them off. Anything running as
// the person could write that file, or close notifications on its own:
// it gets nothing from ABA it didn't have.

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// notesKept: the file keeps the newest this many lines (notifications
// nobody answered stay in it until then).
const notesKept = 64

// notesFile is where this person's tagged notifications are written down
// ("" when there's no runtime folder: then none are).
func notesFile() string {
	rt := os.Getenv("XDG_RUNTIME_DIR")
	if rt == "" || !filepath.IsAbs(rt) {
		return ""
	}
	return filepath.Join(rt, "aba-notes")
}

// withNotes runs fn on the file's lines, under a lock (two notify commands
// may write at once), and writes back what fn returns.
func withNotes(file string, fn func([]string) []string) error {
	if file == "" {
		return fmt.Errorf("no runtime folder")
	}
	f, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	lines = fn(lines)
	if len(lines) > notesKept {
		lines = lines[len(lines)-notesKept:]
	}
	var b bytes.Buffer
	for _, l := range lines {
		b.WriteString(l + "\n")
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.WriteAt(b.Bytes(), 0)
	return err
}

// rememberNote writes down that notification id carries tag.
func rememberNote(file, tag string, id uint32) {
	if !validTag(tag) || id == 0 {
		return
	}
	withNotes(file, func(ls []string) []string { return append(ls, tag+" "+strconv.FormatUint(uint64(id), 10)) })
}

// takeNotes crosses off, and returns, the notification IDs of alert id.
func takeNotes(file, id string) []uint32 {
	tags := map[string]bool{}
	for _, t := range tagsOf(id) {
		tags[t] = true
	}
	var out []uint32
	withNotes(file, func(ls []string) []string {
		keep := ls[:0]
		for _, l := range ls {
			tag, n, ok := strings.Cut(l, " ")
			if v, err := strconv.ParseUint(n, 10, 32); ok && err == nil && tags[tag] {
				out = append(out, uint32(v))
				continue
			}
			keep = append(keep, l)
		}
		return keep
	})
	return out
}

// Withdraw closes the notifications of alert id (withdraw.go).
func Withdraw(id string) {
	if !ValidWithdraw(id) {
		return
	}
	ids := takeNotes(notesFile(), id)
	if len(ids) == 0 {
		return
	}
	d, err := openDesktop()
	if err != nil {
		lastToastErr = err.Error()
		return
	}
	defer d.conn.Close()
	for _, n := range ids {
		d.close(n)
	}
}
