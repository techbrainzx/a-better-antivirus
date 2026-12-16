package selinux

import (
	"os"
	"path/filepath"
	"testing"
)

func TestContextFields(t *testing.T) {
	if got := typeOf("unconfined_u:object_r:lib_t:s0\x00"); got != "lib_t" {
		t.Errorf("typeOf = %q", got)
	}
	if got := typeOf("system_u:system_r:init_t:s0-s0:c0.c1023"); got != "init_t" {
		t.Errorf("typeOf with an MLS range = %q", got)
	}
	if got := typeOf("garbage"); got != "" {
		t.Errorf("typeOf of no context = %q", got)
	}
	got, err := withType("unconfined_u:object_r:lib_t:s0-s0:c0.c1023", "bin_t")
	if err != nil || got != "unconfined_u:object_r:bin_t:s0-s0:c0.c1023" {
		t.Errorf("withType = %q, %v", got, err)
	}
	if _, err := withType("x", "bin_t"); err == nil {
		t.Error("withType accepted something that isn't a context")
	}
}

func TestSpec(t *testing.T) {
	// What issue #60's reporter typed, and what `semanage fcontext -l -C` lists.
	if got := spec("/usr/local/lib/file-access-monitor/"); got != "/usr/local/lib/file-access-monitor(/.*)?" {
		t.Errorf("spec = %q", got)
	}
	if got := spec("/opt/a.b"); got != `/opt/a\.b(/.*)?` {
		t.Errorf("spec = %q", got)
	}
	if got := spec("/opt/ABA(1)[x]"); got != `/opt/ABA\(1\)\[x\](/.*)?` {
		t.Errorf("literal folder pattern = %q", got)
	}
}

// With SELinux off nothing is mislabelled, and labelling does nothing.
func TestOff(t *testing.T) {
	old := root
	root = t.TempDir()
	defer func() { root = old }()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "aba"), []byte("x"), 0o755)
	if Enabled() {
		t.Fatal("Enabled with no enforce file")
	}
	if bad := Mislabelled(dir); bad != nil {
		t.Errorf("Mislabelled = %v", bad)
	}
	if how, err := LabelProgramDir(dir); how != "" || err != nil {
		t.Errorf("LabelProgramDir = %q, %v", how, err)
	}
	os.WriteFile(filepath.Join(root, "enforce"), []byte("1\n"), 0o644)
	if !Enabled() || !Enforcing() {
		t.Error("enforce=1 isn't enabled and enforcing")
	}
}

// On a machine with SELinux on (a Fedora VM), a file can be relabelled.
func TestLabelReal(t *testing.T) {
	if !Enabled() || os.Geteuid() != 0 {
		t.Skip("needs SELinux on, and root")
	}
	dir, err := os.MkdirTemp("/usr/local/lib", "aba-selinux-test")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "famsvc")
	os.WriteFile(f, []byte("x"), 0o755)
	if FileType(f) == ProgramType {
		t.Skipf("%s is %s already", dir, ProgramType)
	}
	if err := Label(f); err != nil {
		t.Fatal(err)
	}
	if got := FileType(f); got != ProgramType {
		t.Errorf("after Label: %q", got)
	}
}
