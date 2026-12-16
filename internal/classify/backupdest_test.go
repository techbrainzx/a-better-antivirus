package classify

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestDestHost(t *testing.T) {
	for _, c := range []struct{ place, host string }{
		{"jake@203.0.113.9:/backup", "203.0.113.9"},
		{"nas:backup", "nas"},
		{"ssh://x@nas.local:2222/repo", "nas.local"},
		{"sftp:jake@nas:/srv/restic", "nas"},
		{"sftp://nas/srv/restic", "nas"},
		{"[fd00::5]:/backup", "[fd00::5]"},
		{"jake@[fd00::5]:/backup", "[fd00::5]"},
		{"/mnt/backup", ""},
		{`D:\Backup`, ""},
		{`\\nas\backup`, ""},
		{"s3:example.net/bucket", ""},
		{"rest:https://x/", ""},
		{"remote:2026-12-11", "remote"}, // (a place rclone names: the tool is told apart by its rule, not here)
		{"https://x/y", ""},
		{"", ""},
	} {
		h, ok := DestHost(c.place)
		if h != c.host || ok != (c.host != "") {
			t.Errorf("DestHost(%q) = %q %v, want %q", c.place, h, ok, c.host)
		}
	}
}

func TestBackupDestinationClassification(t *testing.T) {
	for _, tc := range []struct{ cmd, kind, place string }{
		{"scp /home/sam/data user@nas:/backup", config.DestSSH, "user@nas:/backup"},
		{"tar -czf /mnt/archive.tgz /home/sam", config.DestVolume, "/mnt/archive.tgz"},
		{"cp --target-directory=/mnt/archive /home/sam", "", ""},
		{"rsync -a /home/sam nas:backup", config.DestSSH, "nas:backup"},
		{"rsync -a /home/sam /mnt/docs-2026-12-10", config.DestVolume, "/mnt/docs-2026-12-10"},
		{"rclone sync /home/sam remote:docs", config.DestNetwork, "remote:docs"},
		{"restic -r sftp:alice@nas:/data backup /home/sam", config.DestSSH, "sftp:alice@nas:/data"},
		{`C:\Windows\System32\Robocopy.exe C:\Users\sam D:\Backup /E`, config.DestVolume, `D:\Backup`},
		{`C:\Windows\System32\Robocopy.exe C:\Users\sam \\nas\backup /E`, config.DestShare, `\\nas\backup`},
	} {
		k, p := BackupDestination(tc.cmd)
		if k != tc.kind || p != tc.place {
			t.Errorf("%s: %q, %q", tc.cmd, k, p)
		}
	}
	for _, arg := range []string{"-o ControlMaster=auto", "-oControlPath=x", "-o ProxyCommand=x", "-oProxyJump=host"} {
		if !SharedTransport("rsync -e 'ssh " + arg + "' docs nas:x") {
			t.Errorf("missed %q", arg)
		}
	}
}

func TestBackupDestinationMissingOrChanged(t *testing.T) {
	for _, kind := range []string{config.DestSSH, config.DestShare, config.DestVolume} {
		pinned := config.BackupDest{Kind: kind, ID: "10.0.0.1:22"}
		r := config.IgnoreRule{Path: "rsync", CommandLine: "rsync -a /home/sam nas:backup", Dest: &pinned}
		current := pinned
		known := true
		c := &Classifier{CommandLine: func(uint32) string { return r.CommandLine }, DestNow: func(uint32, string) (config.BackupDest, bool) { return current, known }}
		if d := c.destMiss(r, 9); d != nil {
			t.Fatalf("same destination: %+v", d)
		}
		current.ID = "203.0.113.1:22"
		if d := c.destMiss(r, 9); d == nil || d.Kind != "place" || d.Was != pinned.ID || d.Now != current.ID {
			t.Fatalf("changed destination: %+v", d)
		}
		current = pinned
		known = false
		if d := c.destMiss(r, 9); d == nil || d.Kind != "destUnseen" {
			t.Fatalf("unknown destination: %+v", d)
		}
		known = true
		c.Exited = 9
		if c.destMiss(r, 9) == nil {
			t.Fatal("trusted an exited PID")
		}
		c.Exited = 0
		r.Dest = nil
		if c.destMiss(r, 9) == nil {
			t.Fatal("auto-approved legacy destination")
		}
	}
}

// A run that had ended: only where that run was verified sending to while
// it ran (ExitedDest) counts; its PID is never looked up.
func TestDestOfARunThatHasEnded(t *testing.T) {
	pinned := config.BackupDest{Kind: config.DestVolume, ID: "disk|/home"}
	r := config.IgnoreRule{Path: "/usr/bin/tar", CommandLine: "tar cf /home/sam/b.tar /home/sam", Starter: "/usr/lib/systemd/systemd", Dest: &pinned}
	known := true
	c := &Classifier{Exited: 9, CommandLine: func(uint32) string { return r.CommandLine },
		DestNow: func(uint32, string) (config.BackupDest, bool) {
			t.Fatal("an ended run's PID looked up")
			return pinned, true
		},
		ExitedDest: func(string) (config.BackupDest, bool) { return pinned, known }}
	if d := c.destMiss(r, 9); d != nil {
		t.Fatalf("verified while it ran, still refused: %+v", d)
	}
	known = false
	if d := c.destMiss(r, 9); d == nil || d.Kind != "destUnseen" {
		t.Fatalf("never verified, yet covered: %+v", d)
	}
}
