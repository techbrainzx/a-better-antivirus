//go:build linux || darwin

package watchdog

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The check is a shell script the shell accepts, about ABA's own program.
func TestScriptIsShell(t *testing.T) {
	s := script()
	cmd := exec.Command("/bin/sh", "-n")
	cmd.Stdin = strings.NewReader(s)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sh -n: %v\n%s\n%s", err, out, s)
	}
	if !strings.Contains(s, shQuote(paths.InstalledService())) || !strings.Contains(s, Message) {
		t.Fatalf("script:\n%s", s)
	}
}

// The check, run for real with a program that doesn't exist and a fake
// notifier: it waits, looks again, then says what's wrong.
func TestScriptSaysWhy(t *testing.T) {
	s := strings.Replace(checkScript("false", `echo "NOTIFY: $msg"`, "/"), "sleep 90", "sleep 0", 1)
	s = strings.Replace(s, "prog="+shQuote(paths.InstalledService()), "prog=/nonexistent/famsvc", 1)
	out, err := exec.Command("/bin/sh", "-c", s).CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if !strings.Contains(string(out), "NOTIFY: Its background service") || !strings.Contains(string(out), "its program is gone (/nonexistent/famsvc)") {
		t.Fatalf("output: %s", out)
	}
	// Running: says nothing.
	s = strings.Replace(checkScript("true", `echo "NOTIFY: $msg"`, "/"), "prog="+shQuote(paths.InstalledService()), "prog=/bin/sh", 1)
	out, err = exec.Command("/bin/sh", "-c", s).CombinedOutput()
	if err != nil || strings.Contains(string(out), "NOTIFY") {
		t.Fatalf("running: %v: %s", err, out)
	}
}

// Uninstalled while it waited: nothing said.
func TestScriptQuietOnceUninstalled(t *testing.T) {
	s := strings.Replace(checkScript("false", `echo "NOTIFY: $msg"`, "/nonexistent/agent"), "sleep 90", "sleep 0", 1)
	out, err := exec.Command("/bin/sh", "-c", s).CombinedOutput()
	if err != nil || strings.Contains(string(out), "NOTIFY") {
		t.Fatalf("%v: %s", err, out)
	}
}

// Run every 2 minutes, it says a stop once (and again each hour it stays
// off), not every time it looks; a service running again clears its note.
func TestScriptSaysOncePerStop(t *testing.T) {
	dir := t.TempDir()
	run := func(running string) string {
		s := strings.Replace(checkScript(running, `echo "NOTIFY: $msg"`, "/"), "sleep 90", "sleep 0", 1)
		s = strings.Replace(s, "prog="+shQuote(paths.InstalledService()), "prog=/bin/sh", 1)
		cmd := exec.Command("/bin/sh", "-c", s)
		cmd.Env = append(os.Environ(), "XDG_RUNTIME_DIR="+dir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		return string(out)
	}
	if out := run("false"); !strings.Contains(out, "NOTIFY: Its background service") {
		t.Fatalf("first look: %s", out)
	}
	if out := run("false"); strings.Contains(out, "NOTIFY") {
		t.Fatalf("said twice in a row: %s", out)
	}
	if out := run("true"); strings.Contains(out, "NOTIFY") {
		t.Fatalf("running: %s", out)
	}
	if m, _ := filepath.Glob(filepath.Join(dir, ".aba-check-said-*")); len(m) != 0 {
		t.Fatalf("note kept while running: %v", m)
	}
	if out := run("false"); !strings.Contains(out, "NOTIFY") {
		t.Fatalf("a new stop not said: %s", out)
	}
}

// Two writers at once (the installer's setup and the service just started,
// after an update) both succeed and leave the whole file, no temporary one.
func TestWriteIfChangedTwoAtOnce(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "com.example.stopcheck.plist")
	for round := 0; round < 50; round++ {
		os.Remove(p)
		want := []byte(fmt.Sprintf("plist round %d\n", round))
		errs := make(chan error, 2)
		for i := 0; i < 2; i++ {
			go func() { errs <- writeIfChanged(p, want, 0o644) }()
		}
		for i := 0; i < 2; i++ {
			if err := <-errs; err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if got, _ := os.ReadFile(p); string(got) != string(want) {
			t.Fatalf("round %d: %q", round, got)
		}
	}
	if left, _ := filepath.Glob(p + ".new*"); len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
}
