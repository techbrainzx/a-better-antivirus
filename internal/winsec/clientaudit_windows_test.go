package winsec

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// inheritedClient counts the client rules p got from above.
func inheritedClient(t *testing.T, p string) int {
	t.Helper()
	sacl, _, err := folderSACL(p)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for i := uint32(0); sacl != nil && i < aclAceCount(sacl); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(sacl, i, &ace) == nil && ace.Header.AceType == systemAuditAceType &&
			uint32(ace.Mask) == ClientAuditMask && ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			n++
		}
	}
	return n
}

// The rule goes on a modules folder, reaches what's below it (there now, and
// made later: Raid's own module folder), and comes off again, alone.
func TestClientAudit(t *testing.T) {
	if EnablePrivilege(SeSecurityPrivilege) != nil {
		t.Skip("needs an administrator (SeSecurityPrivilege)")
	}
	mods := t.TempDir()
	core := filepath.Join(mods, "core-1", "core")
	if err := os.MkdirAll(core, 0o755); err != nil {
		t.Fatal(err)
	}
	start := filepath.Join(core, "start.js")
	os.WriteFile(start, []byte("x"), 0o644)
	if err := SetRecorderAudit(mods); err != nil { // someone else's rule, kept
		t.Fatal(err)
	}
	if err := SetClientAudit(mods); err != nil {
		t.Fatal(err)
	}
	if err := SetClientAudit(mods); err != nil { // twice: once
		t.Fatal(err)
	}
	if ok, err := HasClientAudit(mods); err != nil || !ok {
		t.Fatalf("no rule: %v %v", ok, err)
	}
	sacl, _, _ := folderSACL(mods)
	if n := len(clientACEs(sacl)); n != 1 {
		t.Errorf("%d rules", n)
	}
	if inheritedClient(t, start) != 1 || inheritedClient(t, core) != 1 {
		t.Errorf("not passed on to what's there")
	}
	later := filepath.Join(mods, "core-999", "core")
	os.MkdirAll(later, 0o755)
	os.WriteFile(filepath.Join(later, "start.js"), []byte("y"), 0o644)
	if inheritedClient(t, filepath.Join(later, "start.js")) != 1 {
		t.Errorf("not passed on to a folder made later")
	}
	if err := ClearClientAudit(mods); err != nil {
		t.Fatal(err)
	}
	if ok, _ := HasClientAudit(mods); ok {
		t.Error("still there")
	}
	if inheritedClient(t, start) != 0 {
		t.Error("still on what's below")
	}
	if ok, _ := HasRecorderAudit(mods); !ok {
		t.Error("someone else's rule was taken off too")
	}
	ClearRecorderAudit(mods)
}

// The plugin-folder rule is on the folder itself too (a plugin moved in
// names its mover), reaches what's below, and comes off with
// ClearClientAudit, alone.
func TestPluginAudit(t *testing.T) {
	if EnablePrivilege(SeSecurityPrivilege) != nil {
		t.Skip("needs an administrator (SeSecurityPrivilege)")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "a.plugin.js")
	os.WriteFile(p, []byte("x"), 0o644)
	if err := SetRecorderAudit(dir); err != nil {
		t.Fatal(err)
	}
	if err := SetPluginAudit(dir); err != nil {
		t.Fatal(err)
	}
	if err := SetPluginAudit(dir); err != nil {
		t.Fatal(err)
	}
	if ok, err := HasPluginAudit(dir); err != nil || !ok {
		t.Fatalf("no rule: %v %v", ok, err)
	}
	sacl, _, _ := folderSACL(dir)
	if n := len(clientACEsOf(sacl, pluginInherit)); n != 1 {
		t.Errorf("%d rules", n)
	}
	if n := len(clientACEsOf(sacl, clientInherit)); n != 0 {
		t.Errorf("taken for the modules rule: %d", n)
	}
	if inheritedClient(t, p) != 1 {
		t.Error("not passed on")
	}
	if err := ClearClientAudit(dir); err != nil {
		t.Fatal(err)
	}
	if ok, _ := HasPluginAudit(dir); ok {
		t.Error("still there")
	}
	if ok, _ := HasRecorderAudit(dir); !ok {
		t.Error("someone else's rule was taken off too")
	}
	ClearRecorderAudit(dir)
}
