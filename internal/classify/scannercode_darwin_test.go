package classify

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// personMachO: a real Mach-O program (a copy of /bin/sleep) in a folder
// the person running the test owns.
func personMachO(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("/bin/sleep")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "libhook.dylib")
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// started runs a program this test starts itself (never another process)
// and waits until it says it is ready.
func started(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	ready := make(chan string, 1)
	go func() {
		l, _ := bufio.NewReader(out).ReadString('\n')
		ready <- l
	}()
	select {
	case l := <-ready:
		if strings.TrimSpace(l) != "ok" {
			t.Fatalf("%s didn't start: %q", name, l)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s didn't start", name)
	}
	return cmd
}

// loader builds a program that loads a library from a folder the person
// owns (as a library slipped into a scanner would be), and starts it. prog
// is the program, standing for the scanner itself (checked by its
// signature), so the library alone decides.
func loader(t *testing.T) (pid uint32, prog, lib string) {
	t.Helper()
	pid, prog, lib, _ = loaderVia(t, "")
	return pid, prog, lib
}

// loaderVia is loader, the library loaded through a second hard-link name
// (via, a path in the same folder; "": its own name): loaded is that path.
func loaderVia(t *testing.T, via string) (pid uint32, prog, lib, loaded string) {
	t.Helper()
	cc, err := exec.LookPath("clang")
	if err != nil {
		t.Skip("no compiler to build the test program")
	}
	dir, err := filepath.EvalSymlinks(t.TempDir()) // (/var is /private/var, as the system names it)
	if err != nil {
		t.Fatal(err)
	}
	src := map[string]string{
		"main.c": "#include <dlfcn.h>\n#include <stdio.h>\n#include <unistd.h>\nint main(int c, char **v) { if (!dlopen(v[1], RTLD_NOW)) { printf(\"%s\\n\", dlerror()); return 1; } printf(\"ok\\n\"); fflush(stdout); sleep(60); return 0; }\n",
		"hook.c": "int hook(void) { return 1; }\n",
	}
	for n, s := range src {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	lib = filepath.Join(dir, "libhook.dylib")
	for _, args := range [][]string{
		{"-dynamiclib", "-o", lib, filepath.Join(dir, "hook.c")},
		{"-o", filepath.Join(dir, "main"), filepath.Join(dir, "main.c")},
	} {
		if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
			t.Skipf("can't build the test program: %v %s", err, out)
		}
	}
	prog, loaded = filepath.Join(dir, "main"), lib
	if via != "" {
		loaded = filepath.Join(dir, via)
		if err := os.MkdirAll(filepath.Dir(loaded), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(lib, loaded); err != nil {
			t.Skipf("no hard link here: %v", err)
		}
	}
	cmd := started(t, prog, loaded)
	return uint32(cmd.Process.Pid), prog, lib, loaded
}

// liveCode is the classifier looking at what the real process pid has
// mapped as code (the kernel's list), as the service does.
func liveCode(pid uint32) *Classifier {
	return &Classifier{Env: DefaultEnv(), CodeMaps: func(uint32) ([]procinfo.Mapped, error) { return procinfo.CodeMappings(pid) }}
}

// A library loaded from a folder the person owns can't make itself pass
// once loaded (R7-1): what counts is what the process has mapped as code,
// not what the file at that path holds now.
func TestScannerCodeCantHideOnceLoaded(t *testing.T) {
	_, rule, _ := scannerAt(t)
	for _, tc := range []struct {
		name string
		hide func(t *testing.T, lib string)
	}{
		{"as loaded", func(*testing.T, string) {}},
		{"deleted", func(t *testing.T, lib string) {
			if err := os.Remove(lib); err != nil {
				t.Fatal(err)
			}
		}},
		{"deleted, a text file put at its path", func(t *testing.T, lib string) {
			if err := os.Remove(lib); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(lib, []byte("just some text\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"its first bytes rewritten in place", func(t *testing.T, lib string) {
			f, err := os.OpenFile(lib, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.WriteAt([]byte("text"), 0); err != nil {
				t.Fatal(err)
			}
			f.Close()
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid, prog, lib := loader(t)
			tc.hide(t, lib)
			why := liveCode(pid).scannerLibraryWhy(pid, prog, rule.Signer)
			if !strings.Contains(why, lib) {
				t.Fatalf("a library loaded from a folder you own wasn't refused (%s): %q", tc.name, why)
			}
		})
	}
}

// The same through a second hard-link name that is then removed (R8-1):
// the kernel then names the mapping by the link's name alone
// ("/alias.dylib"), which is no folder it was in; refused, wherever the
// link was and whichever names are gone.
func TestScannerCodeCantHideThroughAHardLink(t *testing.T) {
	_, rule, _ := scannerAt(t)
	for _, tc := range []struct {
		name, via string
		both      bool // its own name removed too
	}{
		{"the link removed", "alias.dylib", false},
		{"both names removed", "alias.dylib", true},
		{"the link in a folder named System, removed", "System/alias.dylib", false},
		{"the link in a folder named usr/lib, removed", "usr/lib/alias.dylib", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid, prog, lib, loaded := loaderVia(t, tc.via)
			if err := os.Remove(loaded); err != nil {
				t.Fatal(err)
			}
			if tc.both {
				if err := os.Remove(lib); err != nil {
					t.Fatal(err)
				}
			}
			maps, _ := procinfo.CodeMappings(pid)
			if why := liveCode(pid).scannerLibraryWhy(pid, prog, rule.Signer); why == "" {
				t.Fatalf("a library loaded through a hard link passed (%s); mapped: %v", tc.name, maps)
			}
		})
	}
}

// A real Apple tool, live: caffeinate (started by this test) has a logging
// cache mapped that lsof lists among its files; it isn't mapped as code,
// and the tool's run is covered.
func TestScannerCodeOfARealAppleTool(t *testing.T) {
	cmd := exec.Command("/usr/bin/caffeinate", "-t", "20")
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin"}
	if err := cmd.Start(); err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	pid := uint32(cmd.Process.Pid)
	var maps []procinfo.Mapped
	var err error
	for i := 0; i < 50; i++ { // (until it has started: its program and more)
		if maps, err = procinfo.CodeMappings(pid); err == nil && len(maps) > 1 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if err != nil || len(maps) == 0 {
		t.Fatalf("nothing mapped as code for caffeinate: %v", err)
	}
	image, rule, _ := scannerAt(t)
	if why := liveCode(pid).scannerLibraryWhy(pid, image, rule.Signer); why != "" {
		t.Fatalf("caffeinate's code %v was refused: %s", maps, why)
	}
	if files, err := procinfo.CodeFiles(pid); err == nil {
		t.Logf("lsof lists %v; mapped as code: %v", files, maps)
	}
}

// Who can change a file goes by its real owner, mode and access list, of
// the file and every folder above it; a mapping whose file is gone or
// replaced is judged by its folder; the scanner's maker's signed code
// passes only inside the scanner's own app.
func TestScannerCodeOwnership(t *testing.T) {
	_, rule, sig := scannerAt(t)
	mine := personMachO(t)
	app := filepath.Join(t.TempDir(), "ScanPro.app")
	image := filepath.Join(app, "Contents", "MacOS", "ScanPro")
	fw := filepath.Join(app, "Contents", "Frameworks", "ScanCore.dylib")
	elsewhere := filepath.Join(t.TempDir(), "ScanCore.dylib")
	for _, f := range []string{image, fw, elsewhere} {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(mine)
		if err := os.WriteFile(f, b, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	c := &Classifier{Env: DefaultEnv(), Verify: func(p string) provenance.Result {
		if p == fw || p == elsewhere {
			return sig // (signed by the scanner's maker)
		}
		return provenance.Result{}
	}}
	gone := procinfo.Mapped{Path: filepath.Join(filepath.Dir(mine), "gone.dylib"), Dev: 1, Ino: 1}
	for _, tc := range []struct {
		name string
		maps []procinfo.Mapped
		ok   bool
	}{
		{"the system's own", mapsOf([]string{"/usr/bin/caffeinate", "/usr/lib/dyld"}), true},
		{"the scanner itself (its signature is checked)", mapsOf([]string{image}), true},
		{"a Mach-O in your folders", mapsOf([]string{mine}), false},
		{"one gone from your folders", []procinfo.Mapped{gone}, false},
		{"one gone from the system's", []procinfo.Mapped{{Path: "/private/var/db/diagnostics/logd/.gone", Dev: 1, Ino: 1}}, true},
		{"another file at its path now", []procinfo.Mapped{{Path: mine, Dev: 1, Ino: 1}}, false},
		{"its maker's, inside its own app", mapsOf([]string{fw}), true},
		{"its maker's, elsewhere in your folders", mapsOf([]string{elsewhere}), false},
		{"no file the kernel can name", []procinfo.Mapped{{Dev: 1, Ino: 1}}, false},
		{"nothing seen", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c.CodeMaps = func(uint32) ([]procinfo.Mapped, error) { return tc.maps, nil }
			if why := c.scannerLibraryWhy(80, image, rule.Signer); (why == "") != tc.ok {
				t.Fatalf("refused %q, want ok %v", why, tc.ok)
			}
		})
	}
}

func TestACLLines(t *testing.T) {
	for _, tc := range []struct {
		out    string
		change bool
	}{
		{"drwxr-xr-x  2 root  wheel  64 Dec  7 16:58 /x\n", false},
		{"drwxr-xr-x+ 2 root  wheel  64 Dec  7 16:58 /x\n 0: group:everyone deny delete\n", false},
		{"drwxr-xr-x+ 2 root  wheel  64 Dec  7 16:58 /x\n 0: user:a allow list,add_file,search\n", true},
		{"-rwxr-xr-x+ 1 root  wheel  64 Dec  7 16:58 /x\n 0: group:staff inherited allow read,write\n", true},
		{"drwxr-xr-x+ 2 root  wheel  64 Dec  7 16:58 /x\n 0: group:everyone allow list,search,readattr\n", false},
		{"drwxr-xr-x+ 2 root  wheel  64 Dec  7 16:58 /x\n 0: user:root allow add_file\n", false},
	} {
		if got := aclChanges([]byte(tc.out)); got != tc.change {
			t.Errorf("%q: %v, want %v", tc.out, got, tc.change)
		}
	}
}
