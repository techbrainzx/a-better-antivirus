package procinfo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A flatpak's code, named in its own view: /app/bin/pika-backup and the
// runtime's libc aren't this system's files by those names. Judged by
// those names, Pika Backup was "running code anything running as you could
// have put there" and frozen as a stealer (2026-12-10). Named here, they're
// files under the root-only /var/lib/flatpak.
func TestForeignInSandboxNames(t *testing.T) {
	maps := strings.Join([]string{
		"aaaab0000000-aaaab0100000 r-xp 00000000 00:32 77  /app/bin/pika-backup",
		"ffff80000000-ffff80100000 r-xp 00000000 00:32 78  /usr/lib/aarch64-linux-gnu/libc.so.6",
		"ffff90000000-ffff90001000 r--p 00000000 00:32 79  /home/u/not-code.so",
	}, "\n")
	rootOnly := func(p string, deleted bool) bool { return !strings.HasPrefix(p, "/var/lib/flatpak/") }
	asNamed := func(rng, p string, deleted bool) string { return p }
	if f, found := foreignIn(strings.NewReader(maps), asNamed, rootOnly); !found || f != "/app/bin/pika-backup" {
		t.Fatalf("judged by its own names: %q %v, want /app/bin/pika-backup", f, found)
	}
	var asked []string
	here := func(rng, p string, deleted bool) string {
		asked = append(asked, rng)
		return "/var/lib/flatpak/app/x/files" + p
	}
	if f, found := foreignIn(strings.NewReader(maps), here, rootOnly); found {
		t.Fatalf("named here: %q is foreign", f)
	}
	if len(asked) != 2 || asked[0] != "aaaab0000000-aaaab0100000" {
		t.Fatalf("looked up %v: want the two code mappings by their range", asked)
	}
	// A file named here that is foreign stays foreign.
	bad := func(rng, p string, deleted bool) string { return "/home/u/.local/share/flatpak/app/x/files" + p }
	if f, found := foreignIn(strings.NewReader(maps), bad, rootOnly); !found || !strings.HasPrefix(f, "/home/u/") {
		t.Fatalf("a person's own flatpak: %q %v, want the file under /home/u", f, found)
	}
}

// hostPathIn finds a file through the mount it's on: the sandbox's /app is
// a folder of this system's.
func TestHostPathIn(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "files", "bin", "borg")
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("#!/usr/bin/python\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	var running unix.Stat_t
	if err := unix.Stat(file, &running); err != nil {
		t.Fatal(err)
	}
	theirs := []mount{{dev: "0:99", root: "/", point: "/"}, {dev: "0:42", root: filepath.Join(dir, "files"), point: "/app"}}
	ours := []mount{{dev: "0:42", root: "/", point: "/"}}
	if got := hostPathIn(theirs, ours, "/app/bin/borg", &running); got != file {
		t.Fatalf("got %q, want %q", got, file)
	}
	// Not on any mount of ours: not reachable here.
	if got := hostPathIn(theirs, []mount{{dev: "0:7", root: "/", point: "/"}}, "/app/bin/borg", &running); got != "" {
		t.Fatalf("unreachable: got %q", got)
	}
	// A process in ABA's own view: the name it gives is the file.
	if got := HereName(uint32(os.Getpid()), file); got != file {
		t.Fatalf("HereName(self) = %q", got)
	}
}
