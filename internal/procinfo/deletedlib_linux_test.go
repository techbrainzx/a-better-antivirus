package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A deleted library is judged by the folder it was in only in ABA's own view
// of the files; in a view of its own it counts as foreign code.
func TestDeletedLibraryOnlyInABAsOwnView(t *testing.T) {
	if got := deletedLib(42, "/usr/lib/libz.so.1.3", true); got != "/usr/lib/libz.so.1.3" {
		t.Errorf("ABA's own view: %q", got)
	}
	got := deletedLib(42, "/usr/lib/libz.so.1.3", false)
	if got != "/proc/42/root/usr/lib/libz.so.1.3" || !foreignLib(got, true) {
		t.Errorf("a view of its own: %q, foreign %v", got, foreignLib(got, true))
	}
}

// startMapper runs this test binary as a program that maps file as code and
// waits (TestMapsCodeHelper), through wrap (nil: directly).
func startMapper(t *testing.T, file string, wrap []string) *exec.Cmd {
	return startMapperShowing(t, file, file, wrap)
}

// startMapperShowing is startMapper, waiting until its maps show show.
func startMapperShowing(t *testing.T, file, show string, wrap []string) *exec.Cmd {
	self, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	// (from a root-only folder, so that the program itself isn't what counts
	// as foreign)
	b, err := os.ReadFile(self)
	if err != nil {
		t.Skip(err)
	}
	prog := "/usr/local/bin/aba-test-mapper"
	if err := os.WriteFile(prog, b, 0o755); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.Remove(prog) })
	args := append(append([]string(nil), wrap...), prog, "-test.run", "^TestMapsCodeHelper$")
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "ABA_TEST_MAP="+file)
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	deadline := time.Now().Add(5 * time.Second)
	for {
		b, _ := os.ReadFile("/proc/" + itoa(uint32(cmd.Process.Pid)) + "/maps")
		if strings.Contains(string(b), show) {
			return cmd
		}
		if time.Now().After(deadline) {
			t.Skip("the test program didn't map the file here")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Live (root, as in the container): a library an update deleted from a
// root-only folder while a program in ABA's own view still runs it is not
// injected code: the commonest case after every apt or dnf upgrade.
func TestUpgradedLibraryIsNotForeignLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root (container only)")
	}
	mapFilesReadable(t)
	lib := "/usr/lib/libaba-test-upgraded.so.1.0"
	if err := os.WriteFile(lib, []byte("code"), 0o755); err != nil {
		t.Skip(err)
	}
	defer os.Remove(lib)
	cmd := startMapper(t, lib, nil)
	os.Remove(lib)
	if f, found := ForeignCode(uint32(cmd.Process.Pid)); found {
		t.Fatalf("a library an upgrade deleted counts as foreign: %s", f)
	}
}

// Live, where this system lets the test make a private view: a file of its
// own mounted over a library's name in a root-only folder, loaded, and then
// deleted, counts as foreign code.
func TestDeletedLibraryInAPrivateViewIsForeignLive(t *testing.T) {
	unshare, err := exec.LookPath("unshare")
	if err != nil || os.Getuid() != 0 {
		t.Skip("needs root and unshare (container only)")
	}
	target := "/usr/lib/libaba-test-target.so.1.0"
	if err := os.WriteFile(target, []byte("real"), 0o755); err != nil {
		t.Skip(err)
	}
	defer os.Remove(target)
	dir, err := os.MkdirTemp("/var/tmp", "aba-lib-")
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(dir)
	own := filepath.Join(dir, "own.so")
	if err := os.WriteFile(own, []byte("own code"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Chown(own, nobody, nobody) // (a file of its own: an ordinary user's)
	cmd := startMapper(t, target, []string{unshare, "-m", "--propagation", "private", "sh", "-c",
		`mount --bind "$1" "$2" && shift 2 && exec "$@"`, "sh", own, target})
	os.Remove(own)
	f, found := ForeignCode(uint32(cmd.Process.Pid))
	if !found {
		t.Fatal("a deleted file of its own, loaded in a private view under a root-only folder's name, passed as that folder's")
	}
	if want := "/proc/" + itoa(uint32(cmd.Process.Pid)) + "/root" + target; f != want {
		t.Errorf("foreign as %q, want %q", f, want)
	}
}

// TestMapsCodeHelper is the program the tests above run: it maps a file as
// code, then waits.
func TestMapsCodeHelper(t *testing.T) {
	file := os.Getenv("ABA_TEST_MAP")
	if file == "" {
		return
	}
	f, err := os.Open(file)
	if err != nil {
		os.Exit(3)
	}
	if _, err := syscall.Mmap(int(f.Fd()), 0, 4, syscall.PROT_READ|syscall.PROT_EXEC, syscall.MAP_PRIVATE); err != nil {
		os.Exit(4)
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}
