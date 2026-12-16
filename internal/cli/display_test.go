package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/displayprefs"
)

func TestDisplayBackupPreviewAndRestore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefs.json")
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		cmd := displayCommands(func() (string, error) { return path, nil })
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SilenceUsage, cmd.SilenceErrors = true, true
		cmd.SetArgs(args)
		err := cmd.Execute()
		return strings.TrimSpace(out.String()), err
	}
	const code = "ABA-DISPLAY-1:dark:ice:pt-BR:150"
	before, err := run("export")
	if err != nil || before != displayprefs.Default().Code() {
		t.Fatalf("export %q %v", before, err)
	}
	out, err := run("restore", code)
	confirm := regexp.MustCompile(`--confirm=[0-9a-f]{16}`).FindString(out)
	if err != nil || confirm == "" || !strings.Contains(out, "100% → 150%") {
		t.Fatalf("preview %q %v", out, err)
	}
	for _, args := range [][]string{{"restore", code, "--confirm="}, {"restore", code + "x", confirm}, {"restore", "ABA-DISPLAY-1:light:ice:pt-BR:150", confirm}} {
		if _, err := run(args...); err == nil {
			t.Fatalf("accepted %+v", args)
		}
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("preview/invalid input wrote file: %v", err)
	}
	if _, err := run("restore", code, confirm); err != nil {
		t.Fatal(err)
	}
	got, err := run("export")
	if err != nil || got != code {
		t.Fatalf("export %q %v", got, err)
	}
	preview, _ := run("restore", before)
	stale := regexp.MustCompile(`--confirm=[0-9a-f]{16}`).FindString(preview)
	changed := displayprefs.Default()
	changed.Zoom = 175
	if err := displayprefs.Save(path, changed); err != nil {
		t.Fatal(err)
	}
	if _, err := run("restore", before, stale); err == nil {
		t.Fatal("restored stale preview")
	}
	if got, _ := run("export"); got != changed.Code() {
		t.Fatal("lost a later edit")
	}
}
