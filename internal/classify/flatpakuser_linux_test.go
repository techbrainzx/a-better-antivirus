package classify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// deployUserFlatpak makes a --user flatpak app's deployed folder under
// home, as flatpak leaves it (deploy record, metadata, desktop file), and
// returns its files folder.
func deployUserFlatpak(t *testing.T, home, id, name string, deployRecord bool, metaID string) string {
	t.Helper()
	d := filepath.Join(home, ".local/share/flatpak/app", id, "aarch64/stable/58aa7811")
	must := func(p, s string) {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if deployRecord {
		must(filepath.Join(d, "deploy"), "x")
	}
	must(filepath.Join(d, "metadata"), "[Application]\nname="+metaID+"\nruntime=org.gnome.Platform/aarch64/50\n")
	must(filepath.Join(d, "export/share/applications", id+".desktop"), "[Desktop Entry]\nName="+name+"\nExec=x\n[Desktop Action y]\nName=Other\n")
	must(filepath.Join(d, "files/bin/pika-backup"), "x")
	return filepath.Join(d, "files")
}

// Pika Backup installed with flatpak --user (2026-12-10): frozen and
// critical as before, said as what it is, with what to do if it's yours;
// never "typical of stealers". Never by a name read from its folder
// (anything running as you can write one: "Pika Backup", or "Firefox"):
// by its own file's name, in "a folder that says it is <ID>".
func TestUserFlatpakWords(t *testing.T) {
	home := t.TempDir()
	files := deployUserFlatpak(t, home, "org.gnome.World.PikaBackup", "Pika Backup", true, "org.gnome.World.PikaBackup")
	ufCache = map[string]userFlatpakApp{}
	want := func(t *testing.T, why string, parts ...string) {
		t.Helper()
		for _, p := range append(parts, "installed for your account only (flatpak --user)", "can't tell it from a copy made to look like it", `choose "This is my backup app"`) {
			if !strings.Contains(why, p) {
				t.Errorf("reason lacks %q: %q", p, why)
			}
		}
		if strings.Contains(why, "typical of stealers") {
			t.Errorf("a --user flatpak called typical of stealers: %q", why)
		}
		if strings.Contains(why, "Pika Backup") {
			t.Errorf("a --user flatpak named by its own folder's word: %q", why)
		}
	}
	mark := func(t *testing.T, v Verdict, want FlatpakMark) {
		t.Helper()
		if v.App != "" {
			t.Errorf("App = %q from a folder the person can write", v.App)
		}
		if v.Flatpak == nil || *v.Flatpak != want {
			t.Errorf("Flatpak = %+v, want %+v", v.Flatpak, want)
		}
	}

	// Its own program read the bait (the folder picker).
	procs := session()
	procs[30] = proc{parent: 1, image: files + "/bin/pika-backup", args: []string{"pika-backup"}}
	world(t, procs)
	v, _ := verdict(30, files+"/bin/pika-backup")
	if v.Tier != config.TierCritical {
		t.Fatalf("own program: %v %q", v.Tier, v.Reasons)
	}
	want(t, v.Reasons[0], "pika-backup runs from a folder that says it is the Flatpak app org.gnome.World.PikaBackup")
	mark(t, v, FlatpakMark{ID: "org.gnome.World.PikaBackup", File: "pika-backup"})

	// Its borg: the runtime's python (root's) running the app's libraries.
	procs[31] = proc{parent: 1, image: "/usr/bin/python3.13", args: []string{"/usr/bin/python", "/usr/bin/borg"}, foreign: files + "/lib/libfuse3.so.3.18.2"}
	world(t, procs)
	v, _ = verdict(31, "/usr/bin/python3.13")
	if v.Tier != config.TierCritical {
		t.Fatalf("its borg: %v %q", v.Tier, v.Reasons)
	}
	want(t, v.Reasons[0], "python3.13 is running code from a folder that says it is the Flatpak app org.gnome.World.PikaBackup, installed for your account only")
	mark(t, v, FlatpakMark{ID: "org.gnome.World.PikaBackup", Via: "python3.13"})

	// A reader it started.
	procs[32] = proc{parent: 30, image: "/usr/bin/cat", args: []string{"cat"}}
	world(t, procs)
	v, _ = verdict(32, "/usr/bin/cat")
	if v.Tier != config.TierCritical {
		t.Fatalf("started by it: %v %q", v.Tier, v.Reasons)
	}
	want(t, v.Reasons[0], "cat was started by pika-backup, which runs from a folder that says it is the Flatpak app org.gnome.World.PikaBackup")
	mark(t, v, FlatpakMark{ID: "org.gnome.World.PikaBackup", File: "pika-backup", By: "cat"})

	// A folder made to look like Firefox (its .desktop says Firefox): never
	// called Firefox, by the card or as the app.
	fake := deployUserFlatpak(t, home, "org.mozilla.firefox", "Firefox", true, "org.mozilla.firefox")
	ufCache = map[string]userFlatpakApp{}
	procs[33] = proc{parent: 1, image: fake + "/bin/pika-backup", args: []string{"x"}}
	world(t, procs)
	v, _ = verdict(33, fake+"/bin/pika-backup")
	if v.Tier != config.TierCritical {
		t.Fatalf("fake Firefox: %v %q", v.Tier, v.Reasons)
	}
	want(t, v.Reasons[0], "pika-backup runs from a folder that says it is the Flatpak app org.mozilla.firefox")
	if strings.Contains(strings.Join(v.Reasons, " "), "Firefox") {
		t.Errorf("fake Firefox named Firefox: %q", v.Reasons)
	}
	mark(t, v, FlatpakMark{ID: "org.mozilla.firefox", File: "pika-backup"})

	// Not a deployed flatpak (no deploy record, or metadata naming another
	// app): judged as any program in your folder.
	for _, c := range []struct {
		id, meta string
		rec      bool
	}{{"org.example.Fake", "org.example.Fake", false}, {"org.example.Other", "org.gnome.World.PikaBackup", true}} {
		f := deployUserFlatpak(t, home, c.id, "Fake", c.rec, c.meta)
		ufCache = map[string]userFlatpakApp{}
		procs[40] = proc{parent: 1, image: f + "/bin/pika-backup", args: []string{"x"}}
		world(t, procs)
		v, _ = verdict(40, f+"/bin/pika-backup")
		if v.Tier != config.TierCritical || strings.Contains(v.Reasons[0], "flatpak --user") {
			t.Errorf("%s: %v %q", c.id, v.Tier, v.Reasons)
		}
	}
}

// One backup's rows name one program the same way every run: the app
// ("Pika Backup"), whichever of its tools read (its borg: the runtime's
// python running the app's script), never "borg" one run and "python3.13"
// the next (2026-12-10). Not an app that only started the reader.
func TestFlatpakAppNamesTheReader(t *testing.T) {
	root := t.TempDir()
	old := flatpakSystem
	flatpakSystem = root + "/var/lib/flatpak/"
	t.Cleanup(func() { flatpakSystem = old; ufCache = map[string]userFlatpakApp{} })
	ufCache = map[string]userFlatpakApp{}
	d := filepath.Join(root, "var/lib/flatpak/app/org.gnome.World.PikaBackup/aarch64/stable/58aa7811")
	for p, s := range map[string]string{
		"deploy":   "x",
		"metadata": "[Application]\nname=org.gnome.World.PikaBackup\n",
		"export/share/applications/org.gnome.World.PikaBackup.desktop": "[Desktop Entry]\nName=Pika Backup\n",
		"files/bin/borg":        "#!/usr/bin/python\n",
		"files/bin/pika-backup": "x",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(d, p)), 0o755)
		os.WriteFile(filepath.Join(d, p), []byte(s), 0o644)
	}
	files := filepath.Join(d, "files")
	procs := session()
	procs[30] = proc{parent: 1, image: files + "/bin/pika-backup", args: []string{"pika-backup"}}
	procs[31] = proc{parent: 30, image: "/usr/bin/python3.13", args: []string{"/usr/bin/python", files + "/bin/borg", "create"}}
	procs[32] = proc{parent: 30, image: "/usr/bin/cat", args: []string{"cat"}}
	world(t, procs)
	for pid, want := range map[uint32]string{30: "Pika Backup", 31: "Pika Backup", 32: ""} {
		traceCache = map[uint32]traced{}
		v, _ := verdict(pid, procs[pid].image)
		if v.App != want {
			t.Errorf("pid %d (%s): App = %q, want %q", pid, procs[pid].image, v.App, want)
		}
	}

	// The same app installed with --user: no name from its folder.
	home := t.TempDir()
	uf := deployUserFlatpak(t, home, "org.gnome.World.PikaBackup", "Pika Backup", true, "org.gnome.World.PikaBackup")
	os.WriteFile(filepath.Join(uf, "bin/borg"), []byte("#!/usr/bin/python\n"), 0o644)
	procs[40] = proc{parent: 1, image: uf + "/bin/pika-backup", args: []string{"pika-backup"}}
	procs[41] = proc{parent: 40, image: "/usr/bin/python3.13", args: []string{"/usr/bin/python", uf + "/bin/borg", "create"}}
	world(t, procs)
	for _, pid := range []uint32{40, 41} {
		traceCache = map[uint32]traced{}
		ufCache = map[string]userFlatpakApp{}
		if v, _ := verdict(pid, procs[pid].image); v.App != "" {
			t.Errorf("--user pid %d (%s): App = %q, want none", pid, procs[pid].image, v.App)
		}
	}
}

func TestUserFlatpakScriptOnlyAndStarter(t *testing.T) {
	const id = "org.gnome.World.PikaBackup"
	const image = "/usr/bin/python3.13"
	const operand = "/app/bin/borg"
	files := deployUserFlatpak(t, t.TempDir(), id, "Pika Backup", true, id)
	procs := session()
	procs[30] = proc{parent: 1, image: files + "/bin/pika-backup"}
	procs[31] = proc{parent: 30, image: "/usr/bin/bwrap"}
	procs[32] = proc{parent: 31, image: image, args: []string{"python3.13", operand, "create", "/mnt/repo::docs-2026-12-11", "/home/sam/Documents"}}
	world(t, procs)
	view.Here = func(pid uint32, p string) string {
		if pid == 32 && p == operand {
			return files + "/bin/borg"
		}
		return p
	}
	v, _ := verdict(32, image)
	if v.Tier != config.TierCritical || v.App != "" || v.Flatpak == nil || v.Flatpak.ID != id || v.Flatpak.Via != "python3.13" {
		t.Fatalf("script-only evidence: %+v", v)
	}
	parents := []procinfo.Ancestor{{PID: 31, CreateTime: 31, Image: procs[31].image}, {PID: 30, CreateTime: 30, Image: procs[30].image}}
	if script, starter := FlatpakBackupStarter(32, image, 32, operand, parents); script != files+"/bin/borg" || starter.PID != 30 {
		t.Fatalf("lost deployment: %q %+v", script, starter)
	}
	for _, wrapper := range []proc{{image: "/usr/bin/bwrap", foreign: "/home/sam/lib.so"}, {image: "/home/sam/bwrap"}, {image: "/usr/bin/bash"}} {
		procs[31] = wrapper
		parents[0].Image = wrapper.image
		if s, _ := FlatpakBackupStarter(32, image, 32, operand, parents); s != "" {
			t.Fatalf("crossed %+v", wrapper)
		}
	}
	if _, ok := userFlatpakOf(&link{rootOnly: true, foreign: "/home/sam/lib.so", script: files + "/bin/borg", code: codeScript}); ok {
		t.Fatal("the script obscured unrelated code")
	}
}
