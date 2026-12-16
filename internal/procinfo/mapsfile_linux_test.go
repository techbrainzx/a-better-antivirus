package procinfo

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// fakeProc is a /proc/PID folder: its maps text, and map_files entries that
// lead to the given files (the kernel's handle on each mapping).
func fakeProc(t *testing.T, maps string, handles map[string]string) string {
	t.Helper()
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, "maps"), []byte(maps), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(d, "map_files"), 0o755)
	for rng, target := range handles {
		if err := os.Symlink(target, filepath.Join(d, "map_files", rng)); err != nil {
			t.Fatal(err)
		}
	}
	return d
}

// The program's own file is found through the kernel's handle on each
// mapping, whatever device and inode numbers the maps text prints.
func TestMapsFileByTheKernelsHandle(t *testing.T) {
	prog := filepath.Join(t.TempDir(), "prog")
	other := filepath.Join(t.TempDir(), "other.so")
	for _, p := range []string{prog, other} {
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var st unix.Stat_t
	if err := unix.Stat(prog, &st); err != nil {
		t.Fatal(err)
	}
	ino := strconv.FormatUint(st.Ino, 10)
	for name, c := range map[string]struct {
		maps    string
		handles map[string]string
		want    bool
	}{
		// btrfs: maps prints the file system's device (00:92), stat the
		// subvolume's own: only the inode number agrees.
		"btrfs (another device in the text)": {
			"aaaa0000-aaaa1000 r-xp 00000000 00:92 " + ino + "  /usr/bin/sleep\nffff0000-ffff1000 rw-p 00000000 00:00 0  [stack]\n",
			map[string]string{"aaaa0000-aaaa1000": prog}, true},
		// overlay on older kernels: the layer below's device and inode.
		"overlay, older kernel (another device and inode)": {
			"aaaa0000-aaaa1000 r-xp 00000000 fd:01 99999999  /usr/bin/sleep\n",
			map[string]string{"aaaa0000-aaaa1000": prog}, true},
		"after other libraries": {
			"bbbb0000-bbbb1000 r-xp 00000000 fd:01 12 /usr/lib/libc.so.6\naaaa0000-aaaa1000 r-xp 00000000 00:92 7  /usr/bin/sleep\n",
			map[string]string{"bbbb0000-bbbb1000": other, "aaaa0000-aaaa1000": prog}, true},
		// Re-pointed: the file it shows isn't among what it has loaded, even
		// where the text names the same inode number.
		"none of its code from the file it shows": {
			"bbbb0000-bbbb1000 r-xp 00000000 00:92 " + ino + " /usr/bin/yes\n",
			map[string]string{"bbbb0000-bbbb1000": other}, false},
		"only memory of its own": {
			"bbbb0000-bbbb1000 r-xp 00000000 00:00 0 \nffff0000-ffff1000 rw-p 00000000 00:00 0  [stack]\n",
			nil, false},
		// No rights to the handles (an ordinary user): no verdict, never
		// "changed".
		"handles that can't be read": {
			"bbbb0000-bbbb1000 r-xp 00000000 00:92 " + ino + " /usr/bin/yes\n",
			map[string]string{"bbbb0000-bbbb1000": "loop"}, true},
		"no maps at all (a kernel thread)": {"", nil, true},
	} {
		d := fakeProc(t, c.maps, c.handles)
		if c.handles["bbbb0000-bbbb1000"] == "loop" {
			l := filepath.Join(d, "map_files", "bbbb0000-bbbb1000")
			os.Remove(l)
			os.Symlink(l, l) // (stat fails, and not for "gone")
		}
		if got := mapsFileIn(d, st.Dev, st.Ino); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
	if !mapsFileIn(filepath.Join(t.TempDir(), "gone"), st.Dev, st.Ino) {
		t.Error("a process whose maps can't be read is called changed")
	}
}

// runFrom starts a copy of sleep from folder dir and waits until it runs.
func runFrom(t *testing.T, dir string) *exec.Cmd {
	t.Helper()
	src, err := exec.LookPath("sleep")
	if err != nil {
		t.Skip("no sleep")
	}
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "sleep")
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(p, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 100; i++ {
		if l, _ := os.Readlink("/proc/" + strconv.Itoa(cmd.Process.Pid) + "/exe"); l == p {
			return cmd
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("didn't start")
	return nil
}

// An honest program run from btrfs (Fedora's and openSUSE's default disk),
// from a subvolume and from the top level: it was never changed after start.
// Needs root, loop devices and mkfs.btrfs (the privileged container).
func TestProgramOnBtrfsIsNotChangedLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	mkfs, err := exec.LookPath("mkfs.btrfs")
	if err != nil {
		t.Skip("no mkfs.btrfs")
	}
	dir := t.TempDir()
	img, top := filepath.Join(dir, "b.img"), filepath.Join(dir, "top")
	if err := os.WriteFile(img, nil, 0o600); err != nil || os.Truncate(img, 300<<20) != nil {
		t.Fatal("image")
	}
	if out, err := exec.Command(mkfs, "-q", img).CombinedOutput(); err != nil {
		t.Skipf("mkfs.btrfs: %v %s", err, out)
	}
	os.Mkdir(top, 0o755)
	if out, err := exec.Command("mount", "-o", "loop", img, top).CombinedOutput(); err != nil {
		t.Skipf("can't mount a loop disk here: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("umount", "-l", top).Run() })
	if out, err := exec.Command("btrfs", "subvolume", "create", filepath.Join(top, "root")).CombinedOutput(); err != nil {
		t.Fatalf("subvolume: %v %s", err, out)
	}
	for _, d := range []string{top, filepath.Join(top, "root")} {
		cmd := runFrom(t, d)
		pid := uint32(cmd.Process.Pid)
		var st unix.Stat_t
		unix.Stat("/proc/"+itoa(pid)+"/exe", &st)
		m, _ := os.ReadFile("/proc/" + itoa(pid) + "/maps")
		t.Logf("%s: stat dev %d:%d; maps: %s", d, unix.Major(st.Dev), unix.Minor(st.Dev), firstLine(string(m)))
		if why := ExeChanged(pid); why != "" {
			t.Errorf("an honest program on btrfs (%s) is called changed: %s", d, why)
		}
	}
}

// The same from an overlay file system (Docker, Podman, Fedora Atomic).
// (On kernels since about 6.8 the maps text already names the overlay; the
// older shape is in TestMapsFileByTheKernelsHandle.)
func TestProgramOnOverlayIsNotChangedLive(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	dir := t.TempDir()
	lower, upper, work, merged := filepath.Join(dir, "l"), filepath.Join(dir, "u"), filepath.Join(dir, "w"), filepath.Join(dir, "m")
	for _, d := range []string{lower, upper, work, merged} {
		os.Mkdir(d, 0o755)
	}
	// The overlay's layers on a tmpfs of their own (an overlay can't sit on
	// the container's own overlay root).
	if out, err := exec.Command("mount", "-t", "tmpfs", "tmpfs", dir).CombinedOutput(); err != nil {
		t.Skipf("can't mount here: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("umount", "-l", dir).Run() })
	for _, d := range []string{lower, upper, work, merged} {
		os.Mkdir(d, 0o755)
	}
	cp := runFrom(t, lower) // (puts sleep in the lower layer)
	cp.Process.Kill()
	cp.Wait()
	if out, err := exec.Command("mount", "-t", "overlay", "overlay", "-o", "lowerdir="+lower+",upperdir="+upper+",workdir="+work, merged).CombinedOutput(); err != nil {
		t.Skipf("can't mount an overlay here: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("umount", "-l", merged).Run() })
	p := filepath.Join(merged, "sleep")
	cmd := exec.Command(p, "60")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	time.Sleep(200 * time.Millisecond)
	pid := uint32(cmd.Process.Pid)
	m, _ := os.ReadFile("/proc/" + itoa(pid) + "/maps")
	t.Logf("maps: %s", firstLine(string(m)))
	if why := ExeChanged(pid); why != "" {
		t.Errorf("an honest program on an overlay is called changed: %s", why)
	}
}

// Where ABA can't read the kernel's handles (an ordinary user): an honest
// program is never called changed.
func TestProgramWithoutRightsToTheHandlesLive(t *testing.T) {
	cmd := runFrom(t, t.TempDir())
	if why := ExeChanged(uint32(cmd.Process.Pid)); why != "" {
		t.Errorf("called changed: %s", why)
	}
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}
