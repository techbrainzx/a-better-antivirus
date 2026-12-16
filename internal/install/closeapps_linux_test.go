package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// copyProgram puts a copy of the system's program name at dir/as.
func copyProgram(t *testing.T, name, dir, as string) string {
	t.Helper()
	src, err := exec.LookPath(name)
	if err != nil {
		t.Skip("no", name)
	}
	if src, err = filepath.EvalSymlinks(src); err != nil {
		t.Skip(err)
	}
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, as)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func startWatched(t *testing.T, c *exec.Cmd) chan struct{} {
	t.Helper()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Process.Kill() })
	done := make(chan struct{})
	go func() { c.Wait(); close(done) }()
	return done
}

func ended(done chan struct{}, in time.Duration) bool {
	select {
	case <-done:
		return true
	case <-time.After(in):
		return false
	}
}

// The app is closed by its real file, never by its name: a stranger's
// program also called aba-app is left alone; an app that doesn't close
// when asked is ended after the wait.
func TestCloseAppsByItsFile(t *testing.T) {
	ours, theirs := t.TempDir(), t.TempDir()
	app := copyProgram(t, "sleep", ours, "aba-app")
	stranger := copyProgram(t, "sleep", theirs, "aba-app")
	appDone := startWatched(t, exec.Command(app, "30"))
	strangerDone := startWatched(t, exec.Command(stranger, "30"))
	time.Sleep(100 * time.Millisecond)
	isApp := func(pid uint32) bool { return runsFrom("/proc", int(pid), ours, app) }
	if n := len(appPIDs(isApp)); n != 1 {
		t.Fatalf("found %d copies of the app, want 1", n)
	}

	closeAppsWith(isApp, 2*time.Second)
	if !ended(appDone, 3*time.Second) {
		t.Fatal("the app wasn't closed")
	}
	if ended(strangerDone, 200*time.Millisecond) {
		t.Fatal("a stranger's program named aba-app was closed")
	}

	// One that ignores SIGTERM: ended (SIGKILL) after the wait.
	sh := copyProgram(t, "sh", ours, "aba-app-sh")
	stubborn := exec.Command(sh, "-c", `trap "" TERM; while :; do sleep 1; done`)
	stubbornDone := startWatched(t, stubborn)
	time.Sleep(100 * time.Millisecond)
	isSh := func(pid uint32) bool { return runsFrom("/proc", int(pid), ours, sh) }
	start := time.Now()
	closeAppsWith(isSh, 500*time.Millisecond)
	if !ended(stubbornDone, 3*time.Second) {
		t.Fatal("an app that ignored SIGTERM wasn't ended")
	}
	if time.Since(start) < 400*time.Millisecond {
		t.Fatal("ended without waiting for it to close")
	}
	if ended(strangerDone, 100*time.Millisecond) {
		t.Fatal("the stranger's program was ended")
	}
}
