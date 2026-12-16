package install

import (
	"strings"
	"testing"
	"time"
)

const testDir = `C:\Program Files\File Access Monitor`

func TestLeftoverNameIsOneOfItsOwn(t *testing.T) {
	now := time.Unix(0, 1796667020707920600)
	if got := leftoverName(testDir+`\aba.exe`, now); got != testDir+`\aba.exe.old-1796667020707920600` {
		t.Errorf("aba.exe: %s", got)
	}
	// An update's old copy has a name of its own already.
	old := testDir + `\aba.exe.old-1796667652525089800`
	if got := leftoverName(old, now); got != old {
		t.Errorf("an update's old copy is renamed again: %s", got)
	}
	// Only the file's own name counts, not a folder's.
	if got := leftoverName(`C:\x.old-1\aba.exe`, now); got == `C:\x.old-1\aba.exe` {
		t.Errorf("a folder's name made it a leftover: %s", got)
	}
}

// The helper deletes the leftovers by their own names and the folders only
// when they're empty: never `rmdir /s` (which deleted a new install's files,
// test run 3, B16), never a file by a name a new install uses.
func TestAfterExitDeletesOnlyItsOwnLeftovers(t *testing.T) {
	files := []string{testDir + `\aba.exe.old-1`, testDir + `\updates\rollback.exe.old-2`}
	dirs := []string{testDir + `\updates`, testDir}
	line, err := afterExitCmdLine(testDir, "aba.exe", files, dirs)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`cmd.exe /d /v:off /c "for /l %i in (1,1,900) do @(`,
		`(if exist "` + testDir + `\aba.exe" exit)`,
		`del /f /q "` + testDir + `\aba.exe.old-1" "` + testDir + `\updates\rollback.exe.old-2" 2>nul`,
		`rmdir "` + testDir + `\updates" 2>nul & rmdir "` + testDir + `" 2>nul`,
		`(if not exist "` + testDir + `\aba.exe.old-1" if not exist "` + testDir + `\updates\rollback.exe.old-2" exit))"`,
	} {
		if !strings.Contains(line, want) {
			t.Errorf("missing %s\nin %s", want, line)
		}
	}
	for _, bad := range []string{"/s", `del /f /q "` + testDir + `" `, `\*`} {
		if strings.Contains(line, bad) {
			t.Errorf("%q in %s", bad, line)
		}
	}
	if !isPendingDelete(line, testDir) {
		t.Error("aba install wouldn't know this helper")
	}
}

func TestAfterExitRefusesOddPaths(t *testing.T) {
	// The paths go into a cmd.exe command line. Program Files never has
	// these characters in it; anything that does is not deleted that way.
	for _, p := range []string{`C:\x" & calc & "`, `C:\100%`, `C:\a&b`, `C:\a^b`, `C:\a!b`} {
		if _, err := afterExitCmdLine(p, "aba.exe", []string{p + `\aba.exe.old-1`}, nil); err == nil {
			t.Errorf("%s as the folder: want a refusal", p)
		}
		if _, err := afterExitCmdLine(testDir, "aba.exe", []string{p}, nil); err == nil {
			t.Errorf("%s as a file: want a refusal", p)
		}
	}
	if _, err := afterExitCmdLine(testDir, "aba.exe", nil, []string{testDir}); err == nil {
		t.Error("no files to wait for: no helper")
	}
	many := make([]string, 200)
	for i := range many {
		many[i] = testDir + `\a-rather-long-file-name-for-a-program-file.dll.old-1796667020707920600`
	}
	if _, err := afterExitCmdLine(testDir, "aba.exe", many, nil); err == nil {
		t.Error("too long for cmd.exe: want a refusal")
	}
}

// `aba install` stops what an uninstall left deleting the folder, this
// version's helper and the one ABA 0.12 and earlier left, and nothing else.
func TestIsPendingDelete(t *testing.T) {
	old := `cmd.exe /d /c "for /l %i in (1,1,900) do @(ping -n 2 127.0.0.1 >nul & rmdir /s /q "` + testDir +
		`" 2>nul & if not exist "` + testDir + `" exit)"`
	for _, c := range []struct {
		line string
		dir  string
		want bool
	}{
		{old, testDir, true},
		{old, strings.ToLower(testDir), true},
		{old, testDir + `\`, true},
		{old, testDir + "2", false},
		{old, `C:\Program Files\File Access`, false},
		{`cmd.exe /c rmdir /s /q "` + testDir + `"`, testDir, false}, // not a loop: not ABA's
		{`cmd.exe /d /c "for /l %i in (1,1,9) do @echo ` + testDir + `"`, testDir, false},
		{old, "", false},
	} {
		if got := isPendingDelete(c.line, c.dir); got != c.want {
			t.Errorf("%s / %s: got %v", c.line, c.dir, got)
		}
	}
}
