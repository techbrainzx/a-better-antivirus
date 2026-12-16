package config

import (
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

func TestBackupRuleIdentity(t *testing.T) {
	r := IgnoreRule{Path: "/usr/bin/python", CommandLine: "python borg", Script: "/app/bin/borg", ScriptSHA256: "bbb",
		HostsKnown: true, Hosts: []string{"one.example", "two.example"}}
	s := r
	s.Hosts = []string{"TWO.EXAMPLE", "one.example", "one.example"}
	if !r.SameProgram(s) || r.ID() != s.ID() {
		t.Fatal("same hosts, different order")
	}
	for _, different := range []func(*IgnoreRule){
		func(s *IgnoreRule) { s.Hosts = []string{"other.example"} },
		func(s *IgnoreRule) { s.HostsKnown = false },
		func(s *IgnoreRule) { s.ScriptSHA256 = "edited" },
		func(s *IgnoreRule) { s.Script = "/tmp/borg" },
	} {
		s = r
		different(&s)
		if r.SameProgram(s) || r.ID() == s.ID() {
			t.Errorf("different pin merged: %+v", s)
		}
	}
	s = r
	s.Script = "/other/borg"
	if r.Repins(s) {
		t.Fatal("another script would inherit this backup's baits")
	}
	s = r
	s.CommandLine = "python BORG"
	if r.SameProgram(s) != paths.FoldsCase() || (r.ID() == s.ID()) != paths.FoldsCase() {
		t.Fatal("command casing doesn't follow comparison on this OS")
	}
}
