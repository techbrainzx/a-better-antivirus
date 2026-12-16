package classify

import (
	"runtime"
	"strings"
	"testing"
)

// A remembered backup whose command changes a little every run is still
// that backup; a run that copies something else, somewhere else, or with
// a new option isn't, and the alert says which (trust-calms round 5).
func TestSameBackupCommand(t *testing.T) {
	docs := []string{"/home/jake/Documents"}
	same := []struct{ name, was, now string }{
		{"borg names each archive anew",
			"/usr/bin/borg create --compression zstd /mnt/backup/repo::2390b6-114fbcc6 /home/jake/Documents",
			"/usr/bin/borg create --compression zstd /mnt/backup/repo::2390b6-8f8f0bf3 /home/jake/Documents"},
		{"a dated tar",
			"/usr/bin/tar czf /mnt/backup/docs-2026-12-10.tgz /home/jake/Documents",
			"/usr/bin/tar czf /mnt/backup/docs-2026-12-11.tgz /home/jake/Documents"},
		{"a dated robocopy folder",
			`C:\Windows\System32\Robocopy.exe C:\Users\jake\Documents D:\Backup\2026-12-10 /E /R:0`,
			`C:\Windows\System32\Robocopy.exe C:\Users\jake\Documents D:\Backup\2026-12-11 /E /R:0`},
		{"rsync --link-dest to the last run",
			"/usr/bin/rsync -a --link-dest=/mnt/backup/2026-12-09 /home/jake/Documents /mnt/backup/2026-12-10",
			"/usr/bin/rsync -a --link-dest=/mnt/backup/2026-12-10 /home/jake/Documents /mnt/backup/2026-12-11"},
		{"a restic time tag",
			"/usr/bin/restic -r /mnt/backup/restic backup --tag 20261210T0300 /home/jake/Documents",
			"/usr/bin/restic -r /mnt/backup/restic backup --tag 20261211T0300 /home/jake/Documents"},
		{"the same command", "/usr/bin/rsync -a /home/jake/Documents /mnt/backup/", "/usr/bin/rsync -a /home/jake/Documents /mnt/backup/"},
	}
	for _, c := range same {
		if d := CommandDiff(c.was, c.now, docs); d != nil {
			t.Errorf("%s: not the same backup: %s", c.name, d.Words())
		}
		if !SameBackupCommand(c.was, c.now, docs) {
			t.Errorf("%s: SameBackupCommand false", c.name)
		}
	}

	type diff struct {
		name, was, now string
		kind, words    string
	}
	rsync := "/usr/bin/rsync -a /home/jake/Documents /mnt/backup/2026-12-10"
	tar := "/usr/bin/tar czf /mnt/backup/docs-2026-12-10.tgz /home/jake/Documents"
	robo := `C:\Windows\System32\Robocopy.exe C:\Users\jake\Documents D:\Backup\2026-12-10 /E /R:0`
	borg := "/usr/bin/borg create /mnt/backup/repo::2390b6-114fbcc6 /home/jake/Documents"
	not := []diff{
		{"a new option (/MIR)", robo, robo + " /MIR", "option", "the command has a new option (/MIR)"},
		{"rsync -e runs a program", rsync, "/usr/bin/rsync -a -e ssh /home/jake/Documents /mnt/backup/2026-12-11", "option", "(-e)"},
		{"tar --to-command", tar, "/usr/bin/tar czf /mnt/backup/docs-2026-12-11.tgz --to-command=sh /home/jake/Documents", "option", "(--to-command)"},
		{"tar --use-compress-program", tar, "/usr/bin/tar czf /mnt/backup/docs-2026-12-11.tgz --use-compress-program=/tmp/x /home/jake/Documents", "option", "(--use-compress-program)"},
		{"zip -T -TT", "/usr/bin/zip -r /mnt/backup/docs-20261210.zip /home/jake/Documents",
			"/usr/bin/zip -r -T -TT /tmp/x /mnt/backup/docs-20261211.zip /home/jake/Documents", "option", "(-T)"},
		{"another folder to copy to", rsync, "/usr/bin/rsync -a /home/jake/Documents /media/usb/2026-12-11", "place",
			"it now copies to a different place (/media/usb instead of /mnt/backup)"},
		{"robocopy to a share", robo, `C:\Windows\System32\Robocopy.exe C:\Users\jake\Documents \\nas\share\2026-12-11 /E /R:0`, "place",
			`(\\nas\share instead of D:\Backup)`},
		{"rsync to another computer", "/usr/bin/rsync -a /home/jake/Documents /mnt/backup/",
			"/usr/bin/rsync -a /home/jake/Documents jake@203.0.113.9:/backup/", "place", "jake@203.0.113.9:/backup instead of /mnt/backup"},
		{"a new borg repository", borg, "/usr/bin/borg create ssh://x@203.0.113.9/repo::2390b6-8f8f0bf3 /home/jake/Documents", "place",
			"(ssh://x@203.0.113.9/repo instead of /mnt/backup/repo)"},
		{"a new restic repository", "/usr/bin/restic -r /mnt/backup/restic backup /home/jake/Documents",
			"/usr/bin/restic -r s3:example.net/bucket backup /home/jake/Documents", "place", "(s3:example.net/bucket instead of /mnt/backup/restic)"},
		{"it also copies another folder", tar, "/usr/bin/tar czf /mnt/backup/docs-2026-12-11.tgz /home/jake/Documents /home/jake/.ssh", "sourceAlso",
			"it now also copies /home/jake/.ssh"},
		{"another folder in place of Documents", rsync, "/usr/bin/rsync -a /home/jake/.ssh /mnt/backup/2026-12-11", "source",
			"it now copies /home/jake/.ssh instead of /home/jake/Documents"},
		{"a remembered folder with other digits", "/usr/bin/rsync -a /home/jake/Documents2023 /mnt/b/",
			"/usr/bin/rsync -a /home/jake/Documents2024 /mnt/b/", "source", "instead of /home/jake/Documents2023"},
		{"another program", rsync, "/usr/bin/rclone copy /home/jake/Documents remote:2026-12-11", "tool", "it now runs rclone instead of rsync"},
	}
	keep := append(docs, "/home/jake/Documents2023")
	for _, c := range not {
		d := CommandDiff(c.was, c.now, keep)
		if d == nil {
			t.Errorf("%s: taken for the same backup", c.name)
			continue
		}
		if d.Kind != c.kind || !strings.Contains(d.Words(), c.words) {
			t.Errorf("%s: %s %q, want %s with %q", c.name, d.Kind, d.Words(), c.kind, c.words)
		}
		if !strings.HasPrefix(d.Words(), "This is not the backup you said was yours: ") {
			t.Errorf("%s: %q", c.name, d.Words())
		}
		if SameBackupCommand(c.was, c.now, keep) {
			t.Errorf("%s: SameBackupCommand true", c.name)
		}
	}
}

func TestBackupPlace(t *testing.T) {
	for _, c := range []struct{ cmd, want string }{
		{"/usr/bin/borg create /mnt/backup/repo::2390b6-114fbcc6 /home/jake/Documents", "/mnt/backup/repo"},
		{"/usr/bin/tar czf /mnt/backup/docs-2026-12-10.tgz /home/jake/Documents", "/mnt/backup"},
		{"/usr/bin/tar -c --file=/mnt/backup/docs.tar /home/jake/Documents", "/mnt/backup"},
		{"/usr/bin/tar -czf - /home/jake/Documents", ""},
		{`C:\Windows\System32\Robocopy.exe C:\Users\jake\Documents D:\Backup\2026-12-10 /E /R:0`, `D:\Backup`},
		{`C:\Windows\System32\Robocopy.exe C:\Users\jake\Documents D:\Backup /MIR`, `D:\Backup`},
		{"/usr/bin/rsync -a --link-dest=/mnt/backup/2026-12-09 /home/jake/Documents /mnt/backup/2026-12-10", "/mnt/backup"},
		{"/usr/bin/rsync -a /home/jake/Documents jake@203.0.113.9:/backup/", "jake@203.0.113.9:/backup"},
		{"/usr/bin/restic -r /mnt/backup/restic backup /home/jake/Documents", "/mnt/backup/restic"},
		{"/usr/bin/restic --repo=/mnt/r backup /home/jake/Documents", "/mnt/r"},
		{"/usr/bin/zip -r /mnt/backup/docs-20261210.zip /home/jake/Documents", "/mnt/backup"},
		{"/usr/bin/rsync", ""},
	} {
		if got := BackupPlace(c.cmd); got != c.want {
			t.Errorf("BackupPlace(%q) = %q, want %q", c.cmd, got, c.want)
		}
	}
}

// Command lines the way the program gets them (internal/cmdline): an
// unquoted program path with blanks, a quoted path with blanks, robocopy's
// trailing-backslash trap ("C:\...\Documents\" reads as an escaped quote:
// one argument, as robocopy itself sees it), cmd /c nesting, and a macOS
// line quoted the shell's way.
func TestBackupCommandWords(t *testing.T) {
	type row struct {
		line string
		want []string
	}
	rows := []row{
		{`C:\Program Files\7-Zip\7z.exe a D:\Backup\docs.7z C:\Users\jake\Documents`,
			[]string{`C:\Program Files\7-Zip\7z.exe`, "a", `D:\Backup\docs.7z`, `C:\Users\jake\Documents`}},
		{`C:\Program Files\PowerShell\7\pwsh.exe -File "C:\Users\jake\My Scripts\backup.ps1"`,
			[]string{`C:\Program Files\PowerShell\7\pwsh.exe`, "-File", `C:\Users\jake\My Scripts\backup.ps1`}},
		{`C:\Windows\System32\Robocopy.exe "C:\Users\jake\Documents\" "D:\Backup\"`,
			[]string{`C:\Windows\System32\Robocopy.exe`, `C:\Users\jake\Documents" D:\Backup"`}},
		{`C:\Windows\System32\Robocopy.exe "C:\Users\jake\My Documents" "D:\Backup\2026-12-10" /E`,
			[]string{`C:\Windows\System32\Robocopy.exe`, `C:\Users\jake\My Documents`, `D:\Backup\2026-12-10`, "/E"}},
		{`C:\Windows\system32\cmd.exe /c "robocopy "C:\Users\jake\Documents" D:\Backup /E"`,
			[]string{`C:\Windows\system32\cmd.exe`, "/c", `robocopy C:\Users\jake\Documents D:\Backup /E`}},
	}
	if runtime.GOOS != "windows" {
		// (A Unix line: on Windows every command line is split Windows'
		// way, where ' is no quote; the PC test's run, 2026-12-10.)
		rows = append(rows, row{`/usr/bin/rsync -a '/Users/jake/My Documents' /Volumes/Backup/2026-12-10`,
			[]string{"/usr/bin/rsync", "-a", "/Users/jake/My Documents", "/Volumes/Backup/2026-12-10"}})
	}
	for _, c := range rows {
		if got := splitCommand(c.line); strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%s:\n got %q\nwant %q", c.line, got, c.want)
		}
	}
	// What that means for a backup: the trap's two folders are one word to
	// robocopy, so ABA can't name where it copies to; a path with blanks is
	// one word; a dated folder with blanks still the same backup.
	if p := BackupPlace(`C:\Windows\System32\Robocopy.exe "C:\Users\jake\Documents\" "D:\Backup\"`); p != "" {
		t.Errorf("the trap: place %q", p)
	}
	was := `C:\Windows\System32\Robocopy.exe "C:\Users\jake\My Documents" "D:\My Backup\2026-12-10" /E`
	now := `C:\Windows\System32\Robocopy.exe "C:\Users\jake\My Documents" "D:\My Backup\2026-12-11" /E`
	if !SameBackupCommand(was, now, []string{`C:\Users\jake\My Documents`}) || BackupPlace(was) != `D:\My Backup` {
		t.Errorf("blanks in quotes: same %v, place %q", SameBackupCommand(was, now, nil), BackupPlace(was))
	}
	mac := `/usr/bin/rsync -a '/Users/jake/My Documents' '/Volumes/My Backup/2026-12-10'`
	if runtime.GOOS != "windows" && (!SameBackupCommand(mac, strings.Replace(mac, "12-10", "12-11", 1), []string{"/Users/jake/My Documents"}) || BackupPlace(mac) != "/Volumes/My Backup") {
		t.Errorf("a macOS line quoted the shell's way: place %q", BackupPlace(mac))
	}
	if d := CommandDiff(was, strings.Replace(now, `D:\My Backup`, `\\nas\share`, 1), nil); d == nil || d.Kind != "place" || d.Now != `\\nas\share` {
		t.Errorf("to a share: %+v", d)
	}
}
