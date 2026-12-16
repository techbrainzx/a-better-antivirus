//go:build linux || darwin

package service

import (
	"os"
	"path/filepath"
	"testing"
)

// make peek: make runs its recipe line with `sh -c '…'`; cat in it reads
// the key and ends. Whether the line's shell had ended yet decided what
// the read was put down to (the shell, or make); now it is make's run,
// the same every time (final Mac test). Not a shell typed into, or one a
// program that isn't running a script started.
func TestARecipeLineIsItsMakefilesRun(t *testing.T) {
	proj := t.TempDir()
	if err := os.WriteFile(filepath.Join(proj, "Makefile"), []byte("peek:\n\tcat ~/.ssh/old_id_rsa > /dev/null\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	line := []string{"/bin/sh", "-c", "cat ~/.ssh/old_id_rsa > /dev/null"}
	if !recipeShell("/bin/sh", line, "/usr/bin/make", []string{"make", "peek"}, proj) {
		t.Error("make's recipe line")
	}
	if !recipeShell("/bin/sh", line, "/usr/local/bin/node", []string{"node", "/usr/local/bin/npm", "run", "peek"}, proj) {
		t.Error("npm run's script line")
	}
	if recipeShell("/bin/sh", line, "/bin/zsh", []string{"-zsh"}, proj) {
		t.Error("a line typed into the terminal's shell")
	}
	if recipeShell("/bin/sh", []string{"/bin/sh", "/tmp/x.sh"}, "/usr/bin/make", []string{"make", "peek"}, proj) {
		t.Error("a script file, not a line")
	}
}
