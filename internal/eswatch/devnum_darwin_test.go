package eswatch

import (
	"encoding/json"
	"strings"
	"testing"
)

// The stat blocks eslogger writes for every file, untrimmed: devfs's st_dev
// (a terminal's, /dev/ttys001) is often negative. Test 2026-12-14: everything
// started in Terminal carries it, and an event that had it couldn't be read,
// so AMOS's script copying 78 baits (and a harmless stand-in doing the same)
// was never seen at all: no alert, no log line.
func TestTerminalWithNegativeDeviceIsSeen(t *testing.T) {
	bait := "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"
	tty := `"tty":{"path":"/dev/ttys001","path_truncated":false,"stat":{"st_gid":4,"st_rdev":268435457,"st_ino":709,"st_uid":501,"st_dev":-283971860,"st_mode":8592}}`
	open := strings.Replace(openLine, `"tty":{"path":"/dev/ttys003"}`, tty, 1)
	open = strings.Replace(open, `"file":{"path_truncated":false,`, `"file":{"path_truncated":false,"stat":{"st_dev":16777229,"st_ino":300592},`, 1)
	if !strings.Contains(open, "-283971860") || !strings.Contains(open, "300592") {
		t.Fatal("test line not built")
	}
	exec := strings.Replace(execLine, `"executable":{"path":"/bin/zsh"}`, `"executable":{"path":"/bin/zsh"},`+tty, 1)
	exec = strings.Replace(exec, `"tty":{"path":"/dev/ttys003"}`, tty, 1)
	evs, execs := collect(t, []string{bait}, open, exec)
	if len(evs) != 1 || evs[0].Op != Read || evs[0].Path != bait || evs[0].Proc.TTY != "/dev/ttys001" {
		t.Fatalf("the read from a terminal: %+v", evs)
	}
	if len(execs) != 1 || execs[0].Proc.Image != "/bin/sh" {
		t.Fatalf("the start from a terminal: %+v", execs)
	}
}

func TestDeviceNumbers(t *testing.T) {
	for in, want := range map[string]devNum{
		"16777229":   16777229,
		"-283971860": 0xef12eeec,
		"-1":         0xffffffff,
		"4294967295": 0xffffffff,
		"null":       0,
	} {
		var d devNum
		if err := json.Unmarshal([]byte(in), &d); err != nil || d != want {
			t.Errorf("%s: %d, %v; want %d", in, d, err, want)
		}
	}
	var d devNum
	if json.Unmarshal([]byte(`"x"`), &d) == nil {
		t.Error("not a number: read as one")
	}
}

// An event about a bait that can't be read is counted and said, never
// dropped without a word.
func TestUnreadableBaitEventIsSaid(t *testing.T) {
	bait := "/Users/a/Library/Application Support/Exodus/exodus.wallet/seed.seco"
	w := New()
	w.Sync([]string{bait})
	var said []string
	w.Logf = func(f string, a ...any) { said = append(said, f) }
	bad := strings.Replace(openLine, `"pid":53306`, `"pid":"x"`, 1)
	w.read(strings.NewReader(bad + "\n" + bad + "\n"))
	if w.Unreadable.Load() != 2 || len(said) != 1 || !strings.Contains(said[0], "couldn't be read") {
		t.Fatalf("unreadable %d, said %q", w.Unreadable.Load(), said)
	}
}
