package classify

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestFlatpakChangedEvidence(t *testing.T) {
	const id = "org.example.Backup"
	const file = "/home/u/.local/share/flatpak/app/" + id + "/arm64/stable/abc/files/bin/backup"
	updated := strings.Replace(file, "/abc/", "/def/", 1)
	mark := FlatpakMark{ID: id, File: "backup"}
	c := &Classifier{Ignore: []config.IgnoreRule{{Path: file, SHA256: "AAA"}}}
	if !c.flatpakChanged(updated, 1, mark) || c.flatpakChanged(file, 1, mark) {
		t.Fatal("another deployment is a change, an unreadable file is unknown")
	}
	for _, pair := range [][2]string{{"/u/", "/v/"}, {id, "org.example.Other"}, {"/arm64/", "/x86/"}, {"/stable/", "/beta/"}, {"/bin/", "/lib/"}, {"/bin/", "/bin/../bin/"}} {
		if c.flatpakChanged(strings.Replace(updated, pair[0], pair[1], 1), 1, mark) {
			t.Errorf("unrelated file matched: %v", pair)
		}
	}
	c.Hash = func(string) string { return "aaa" }
	if c.flatpakChanged(file, 1, mark) {
		t.Fatal("unchanged fingerprint")
	}
	c.Hash = func(string) string { return "edited" }
	if !c.flatpakChanged(file, 1, mark) {
		t.Fatal("missed an in-place edit")
	}
	c.Ignore = append(c.Ignore, config.IgnoreRule{Path: updated, SHA256: "edited"})
	if c.flatpakChanged(updated, 1, mark) {
		t.Fatal("already trusted after update")
	}
	mark.File, mark.Via = "", "python"
	c.Ignore = []config.IgnoreRule{{Path: "/usr/bin/python", Script: file, ScriptSHA256: "aaa"}}
	c.ScriptOf = func(uint32, string) string { return updated }
	if !c.flatpakChanged("/usr/bin/python", 1, mark) {
		t.Fatal("missed script update")
	}
	mark.By = "cat"
	if c.flatpakChanged("/usr/bin/python", 1, mark) {
		t.Fatal("attributed a starter's change to its child")
	}
}
