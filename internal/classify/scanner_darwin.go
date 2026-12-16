package classify

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// ScannerToolFolder: Linux only (see scanner_linux.go); here the system's
// own folders hold no other maker's program (SystemBinary).
func ScannerToolFolder(image string) bool { return false }

// scannerLibraryWhy (macOS): the first file pid has mapped as code that
// someone other than the system can change, and that isn't the scanner's
// own.
//
// What is code is how the process has it mapped (executable, as the kernel
// tells it: procinfo.CodeMappings), never what the file at that path holds
// today: a library can delete itself or rewrite its own first bytes once
// loaded. A mapping whose path no longer holds the mapped file (another
// file there, or none) is judged by the folder it was in. Whether someone
// can change a file is who really owns it and every folder above it, with
// their modes and access lists as the system reports them, not a guess
// from its path. The scanner itself was checked by its signature, and so
// is code inside its own app bundle signed by the same maker; the same
// maker's code anywhere else is judged like any other.
func (c *Classifier) scannerLibraryWhy(pid uint32, image, maker string) string {
	list := c.CodeMaps
	if list == nil {
		list = procinfo.CodeMappings
	}
	maps, err := list(pid)
	if err != nil || len(maps) == 0 {
		return "ABA can't see the code it runs"
	}
	for _, m := range maps {
		if why := c.macCodeWhy(m, image, maker); why != "" {
			return why
		}
	}
	return ""
}

func (c *Classifier) macCodeWhy(m procinfo.Mapped, image, maker string) string {
	f := m.Path
	if f == "" || !filepath.IsAbs(f) {
		return "it has code loaded that ABA can't find the file of"
	}
	if paths.Same(f, image) || sealedSystemFile(f) {
		return "" // (the scanner itself: its signature was checked)
	}
	if !sameFile(f, m) {
		// (Deleted, or another file put at its path since it was loaded:
		// what it was can't be read any more, so it's judged by the
		// folder it was in. A path of "/" or of a folder that is gone is
		// no folder it was in: a link whose name was removed is named so.)
		if d := filepath.Dir(f); d == "/" || existingAbove(f) != d || personCanChange(d) {
			return "it has " + f + " loaded, a file that is gone or replaced now, from a folder someone other than the system can change"
		}
		return ""
	}
	if !personCanChange(f) {
		return ""
	}
	if root := appBundle(image); root != "" && strings.HasPrefix(f, root+"/") && c.Verify != nil && maker != "" {
		if s := c.Verify(f); s.Valid && ScannerSigner(s.Signer, maker) {
			return "" // (inside its own app, signed by its maker)
		}
	}
	return "it runs code from " + f + ", which someone other than the system can change"
}

// sameFile reports whether the file at path f is the one m maps (device
// and inode).
func sameFile(f string, m procinfo.Mapped) bool {
	fi, err := os.Stat(f)
	if err != nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint32(st.Dev) == m.Dev && st.Ino == m.Ino
}

// sealedSystemFile: a file on macOS's sealed, read-only system volume.
func sealedSystemFile(f string) bool {
	for _, p := range []string{"/System/", "/bin/", "/sbin/", "/usr/"} {
		if strings.HasPrefix(f, p) {
			return !strings.HasPrefix(f, "/usr/local/")
		}
	}
	return false
}

// existingAbove: f's nearest folder that is there.
func existingAbove(f string) string {
	d := filepath.Dir(f)
	for d != "/" {
		if _, err := os.Lstat(d); err == nil {
			return d
		}
		d = filepath.Dir(d)
	}
	return d
}

// personCanChange reports whether anyone but root can change p: replace or
// write it, or any folder above it (each can be renamed away and put back
// with other contents). By owner, mode and access list; what can't be
// looked at counts as changeable.
func personCanChange(p string) bool {
	child := ""
	for {
		fi, err := os.Lstat(p)
		if err != nil {
			return true
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return true
		}
		mode := fi.Mode()
		// (A sticky folder's other entries can't be renamed or removed but
		// by their owner: root, here, as checked one step down.)
		if !(child != "" && mode&os.ModeSticky != 0) {
			if mode&0o002 != 0 || mode&0o020 != 0 && st.Gid != 0 {
				return true
			}
		}
		if aclLetsChange(p, st) {
			return true
		}
		if p == "/" {
			return false
		}
		child, p = p, filepath.Dir(p)
	}
}

var aclCache sync.Map // path → aclSeen

type aclSeen struct {
	ctime  syscall.Timespec
	change bool
}

// aclLetsChange reports whether p's access list lets anyone but root
// (user root, group wheel) write, add, remove or re-permission it, as
// `ls -lde` reports the list. Kept per path until its status changes.
func aclLetsChange(p string, st *syscall.Stat_t) bool {
	if v, ok := aclCache.Load(p); ok && v.(aclSeen).ctime == st.Ctimespec {
		return v.(aclSeen).change
	}
	out, err := exec.Command("/bin/ls", "-lde", "--", p).Output()
	change := err != nil || aclChanges(out)
	aclCache.Store(p, aclSeen{st.Ctimespec, change})
	return change
}

// aclChanges: the access-list lines of `ls -lde` output (" 0: group:staff
// allow add_file,delete_child") grant a change to someone but root.
func aclChanges(out []byte) bool {
	lines := bytes.Split(out, []byte("\n"))
	for _, l := range lines[min(1, len(lines)):] {
		f := strings.Fields(string(l))
		if len(f) > 2 && f[2] == "inherited" { // (" 0: user:a inherited allow …")
			f = append(f[:2:2], f[3:]...)
		}
		if len(f) < 4 || !strings.HasSuffix(f[0], ":") || f[2] != "allow" {
			continue
		}
		if f[1] == "user:root" || f[1] == "group:wheel" {
			continue
		}
		for _, perm := range strings.Split(f[3], ",") {
			switch perm {
			case "write", "append", "add_file", "add_subdirectory", "delete", "delete_child", "writesecurity", "chown":
				return true
			}
		}
	}
	return false
}
