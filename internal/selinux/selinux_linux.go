// Package selinux gets ABA's program files the label SELinux needs for the
// service to run as an ordinary system service.
//
// On Fedora, RHEL, CentOS Stream and the like, SELinux decides what a program
// may do by the label on the file it was started from. systemd moves a
// service it starts from a program labelled bin_t into unconfined_service_t;
// one started from anything else stays in systemd's own domain, init_t. ABA's
// program files live in /usr/local/lib/file-access-monitor, which the policy
// labels lib_t (a library folder), so the service ran as init_t, and init_t
// may not put fanotify marks on the files in a home folder: every bait failed
// with "permission denied" (issue #60).
//
// LabelProgramDir gives the folder bin_t: with a rule in the system's own
// list of labels (semanage fcontext) where that tool is installed, so that a
// full relabel of the machine keeps it, and by setting the label on the files
// directly otherwise (what chcon does; a full relabel would undo it, and the
// service puts it back when it starts, see Repair).
package selinux

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// ProgramType is the label systemd starts an ordinary service from.
const ProgramType = "bin_t"

// The folder the kernel shows SELinux's state in (tests point it elsewhere).
var root = "/sys/fs/selinux"

// Enabled reports whether SELinux is on (enforcing or permissive). A
// permissive system is labelled all the same: switched to enforcing, it then
// keeps working.
func Enabled() bool {
	_, err := os.Stat(filepath.Join(root, "enforce"))
	return err == nil
}

// Enforcing reports whether SELinux refuses what its policy doesn't allow
// (rather than only logging it).
func Enforcing() bool {
	b, err := os.ReadFile(filepath.Join(root, "enforce"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// typeOf is the type field of a context "user:role:type:level".
func typeOf(ctx string) string {
	f := strings.Split(strings.TrimRight(ctx, "\x00\n"), ":")
	if len(f) < 3 {
		return ""
	}
	return f[2]
}

// withType is ctx with its type field replaced.
func withType(ctx, t string) (string, error) {
	f := strings.SplitN(strings.TrimRight(ctx, "\x00\n"), ":", 4)
	if len(f) < 3 {
		return "", fmt.Errorf("unexpected SELinux label %q", ctx)
	}
	f[2] = t
	return strings.Join(f, ":"), nil
}

const xattr = "security.selinux"

// FileContext is the SELinux label of the file at p (not following a link).
func FileContext(p string) (string, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Lgetxattr(p, xattr, buf)
		if errors.Is(err, unix.ERANGE) && len(buf) < 1<<16 {
			buf = make([]byte, len(buf)*4)
			continue
		}
		if err != nil {
			return "", err
		}
		return string(bytes.TrimRight(buf[:n], "\x00")), nil
	}
}

// FileType is the type of the label on the file at p ("" if it has none).
func FileType(p string) string {
	c, err := FileContext(p)
	if err != nil {
		return ""
	}
	return typeOf(c)
}

// ProcessContext is the SELinux domain process pid runs in.
func ProcessContext(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/attr/current")
	if err != nil {
		return ""
	}
	return strings.TrimRight(string(b), "\x00\n")
}

// ProcessType is the type of process pid's domain ("init_t", ...).
func ProcessType(pid int) string { return typeOf(ProcessContext(pid)) }

// files are the files and folders under dir, dir first, links left out (a
// link has a label of its own that nothing runs).
func files(dir string) []string {
	var out []string
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&fs.ModeSymlink == 0 {
			out = append(out, p)
		}
		return nil
	})
	return out
}

// Mislabelled lists what under dir doesn't have the program type. Nothing
// when SELinux is off.
func Mislabelled(dir string) []string {
	if !Enabled() {
		return nil
	}
	var bad []string
	for _, p := range files(dir) {
		if FileType(p) != ProgramType {
			bad = append(bad, p)
		}
	}
	return bad
}

// spec is the rule's pattern for dir and everything in it (semanage takes a
// regular expression).
func spec(dir string) string {
	return regexp.QuoteMeta(filepath.Clean(dir)) + "(/.*)?"
}

// tool finds a program of SELinux's tools in the usual places (the service's
// PATH is systemd's, which has them; a script's may not).
func tool(name string) string {
	for _, d := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(d, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func run(name string, args ...string) (string, error) {
	out, err := exec.Command(name, args...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		if s == "" {
			s = err.Error()
		}
		return s, fmt.Errorf("%s %s: %s", filepath.Base(name), strings.Join(args, " "), s)
	}
	return s, nil
}

// hasRule reports whether the system's local list of labels has ABA's rule
// for dir.
func hasRule(semanage, dir string) bool {
	out, err := run(semanage, "fcontext", "-l", "-C")
	if err != nil {
		return false
	}
	want := spec(dir)
	for _, line := range strings.Split(out, "\n") {
		if f := strings.Fields(line); len(f) > 0 && f[0] == want {
			return strings.Contains(line, ":"+ProgramType+":")
		}
	}
	return false
}

// LabelProgramDir gives dir and everything in it the program type. It says
// how ("" when SELinux is off, nothing to do).
func LabelProgramDir(dir string) (string, error) {
	if !Enabled() {
		return "", nil
	}
	how := ""
	var ruleErr error
	if semanage := tool("semanage"); semanage != "" {
		if hasRule(semanage, dir) {
			how = "SELinux rule in place"
		} else if _, err := run(semanage, "fcontext", "-a", "-t", ProgramType, spec(dir)); err != nil {
			// "already defined" with another type (someone's own rule): change it.
			if _, err2 := run(semanage, "fcontext", "-m", "-t", ProgramType, spec(dir)); err2 != nil {
				ruleErr = err
			} else {
				how = "SELinux rule updated"
			}
		} else {
			how = "SELinux rule added"
		}
		if ruleErr == nil {
			if restorecon := tool("restorecon"); restorecon != "" {
				if _, err := run(restorecon, "-RF", dir); err != nil {
					ruleErr = err
				}
			}
		}
	}
	// Whatever still isn't labelled (no semanage, the rule refused, no
	// restorecon): set the label on the files themselves.
	set := 0
	for _, p := range Mislabelled(dir) {
		if err := setType(p, ProgramType); err != nil {
			if ruleErr != nil {
				return "", fmt.Errorf("couldn't label %s %s (%v), nor add a rule for it: %w", p, ProgramType, err, ruleErr)
			}
			return "", fmt.Errorf("couldn't label %s %s: %w", p, ProgramType, err)
		}
		set++
	}
	if bad := Mislabelled(dir); len(bad) > 0 {
		return "", fmt.Errorf("%s still isn't labelled %s (it's %s)", bad[0], ProgramType, FileType(bad[0]))
	}
	switch {
	case how == "":
		how = "labelled " + ProgramType + " directly (semanage isn't installed, so a full relabel of the system undoes it; the service puts it back when it starts)"
	case set > 0:
		how += "; labelled " + ProgramType + " directly too"
	default:
		how += ", files labelled " + ProgramType
	}
	return how, nil
}

// setType changes the type of the label on p.
func setType(p, t string) error {
	cur, err := FileContext(p)
	if err != nil {
		cur = "system_u:object_r:" + t + ":s0"
	}
	next, err := withType(cur, t)
	if err != nil {
		return err
	}
	return unix.Lsetxattr(p, xattr, []byte(next), 0)
}

// Label gives one file (a program just copied into the folder) the program
// type, if SELinux is on and it hasn't got it.
func Label(p string) error {
	if !Enabled() || FileType(p) == ProgramType {
		return nil
	}
	return setType(p, ProgramType)
}

// UnlabelProgramDir takes ABA's rule for dir out of the system's list again
// (the files go with the folder).
func UnlabelProgramDir(dir string) error {
	semanage := tool("semanage")
	if !Enabled() || semanage == "" || !hasRule(semanage, dir) {
		return nil
	}
	_, err := run(semanage, "fcontext", "-d", spec(dir))
	return err
}
