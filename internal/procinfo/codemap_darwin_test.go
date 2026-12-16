package procinfo

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// CodeMappings of a program this test starts itself: its own program and
// dyld, mapped executable; no data file.
func TestCodeMappingsOfAProgramWeStarted(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "20")
	cmd.Env = []string{"HOME=" + t.TempDir()}
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	var maps []Mapped
	var err error
	for i := 0; i < 50; i++ {
		if maps, err = CodeMappings(uint32(cmd.Process.Pid)); err == nil && len(maps) > 1 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	own := false
	for _, m := range maps {
		paths = append(paths, m.Path)
		if m.Path == "/bin/sleep" {
			own = true
			fi, _ := os.Stat("/bin/sleep")
			if st := statOf(fi); st == nil || uint32(st.Dev) != m.Dev || st.Ino != m.Ino {
				t.Fatalf("/bin/sleep mapped as %d/%d, on disk %+v", m.Dev, m.Ino, st)
			}
		}
	}
	if !own {
		t.Fatalf("its own program isn't among its code mappings: %s", strings.Join(paths, ", "))
	}
	t.Logf("code mappings: %s", strings.Join(paths, ", "))
}

func statOf(fi os.FileInfo) *syscall.Stat_t {
	if fi == nil {
		return nil
	}
	st, _ := fi.Sys().(*syscall.Stat_t)
	return st
}
