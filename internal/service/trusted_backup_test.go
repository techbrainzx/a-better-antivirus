package service

import (
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestReloadChecksBackupPins(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "borg")
	starter := filepath.Join(dir, "nightly.sh")
	docs := filepath.Join(dir, "Documents")
	p := alerts.Process{Image: filepath.Join(dir, "python"), CommandLine: "python borg", Starter: starter, StarterSHA256: "AAA",
		Hosted: &alerts.Hosted{Kind: "script", Path: script, SHA256: "bbb"}, SentKnown: true, SentTo: []string{"backup.example"}}
	p.Dest = &config.BackupDest{Kind: config.DestSSH, ID: "192.0.2.1:22"}
	a := &alerts.Alert{Process: &p, Baits: []alerts.BaitHit{{ID: "doc", Path: filepath.Join(docs, "passwords.txt")}}}
	r := config.IgnoreRule{Dest: p.Dest, Path: p.Image, CommandLine: p.CommandLine, Starter: starter, StarterSHA256: "aaa", Script: script, ScriptSHA256: "bbb",
		Baits: []string{"another"}, Folders: []string{docs}, HostsKnown: true, Hosts: []string{"BACKUP.example"}}
	if !trustedBy([]config.IgnoreRule{r}, a) {
		t.Fatal("the same backup, inside its named folder, stayed open")
	}
	for _, different := range []func(*config.IgnoreRule){
		func(s *config.IgnoreRule) { s.Script = filepath.Join(dir, "copy", "borg") },
		func(s *config.IgnoreRule) { s.Starter = filepath.Join(dir, "other.sh") },
		func(s *config.IgnoreRule) { s.StarterSHA256 = "edited" },
		func(s *config.IgnoreRule) { s.Hosts = []string{"other.example"} },
		func(s *config.IgnoreRule) { s.Folders = nil },
		func(s *config.IgnoreRule) { s.Dest = nil },
		func(s *config.IgnoreRule) { s.Dest = &config.BackupDest{Kind: config.DestSSH, ID: "192.0.2.1:2222"} },
	} {
		s := r
		different(&s)
		if trustedBy([]config.IgnoreRule{s}, a) {
			t.Errorf("closed an alert for a different backup: %+v", s)
		}
	}
}
