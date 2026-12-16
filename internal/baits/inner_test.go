package baits

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// Every name an inner bait may have is one LevelDB never takes for one of
// its own files (so it never opens, deletes, counts or repairs it), and
// LevelDB's own names are told apart as LevelDB does (db/filename.cc).
func TestInnerNamesAreNotLevelDBs(t *testing.T) {
	for _, n := range []string{"CURRENT", "LOCK", "LOG", "LOG.old", "MANIFEST-000001", "MANIFEST-000123",
		"000003.log", "000005.ldb", "000007.sst", "000002.dbtmp", "000000.ldb", "1.ldb", "123456789.log"} {
		if !LevelDBParses(n) {
			t.Errorf("%s: LevelDB's own, but not taken for it", n)
		}
	}
	for _, n := range []string{"000005.LDB", "000005.ldb.bak", "MANIFEST-", "MANIFEST-1x", "x000005.ldb", ".ldb",
		"000000-1.ldb", "99999999999999999999999.ldb", "LOG.old.1", "000005 .ldb"} {
		if LevelDBParses(n) {
			t.Errorf("%s: taken for LevelDB's own", n)
		}
	}
	u := config.UserInfo{Variant: "abc123"}
	names := innerNames(u, "inner-discord")
	if len(names) != innerPool {
		t.Fatalf("%d names", len(names))
	}
	seen := map[string]bool{}
	for _, n := range names {
		if LevelDBParses(n) || seen[n] {
			t.Errorf("%s: LevelDB's, or twice", n)
		}
		seen[n] = true
		if !strings.HasSuffix(n, ".ldb") {
			t.Errorf("%s: a grabber looking for .ldb files wouldn't read it", n)
		}
		// Before every name LevelDB gives a file (its numbers start at 1:
		// MANIFEST-000001), by bytes and as NTFS compares (upper case).
		for _, real := range []string{"000001.ldb", "000003.log", "000005.ldb", "CURRENT", "LOCK", "LOG", "LOG.old", "MANIFEST-000001"} {
			if !(n < real) || !(strings.ToUpper(n) < strings.ToUpper(real)) {
				t.Errorf("%s doesn't sort before %s", n, real)
			}
		}
	}
	// Another install, another order (the pick differs from PC to PC).
	if other := innerNames(config.UserInfo{Variant: "zzz999"}, "inner-discord"); other[0] == names[0] && other[1] == names[1] {
		t.Logf("same order for two variants (possible, rare): %s", other[0])
	}
}

// A Discord login folder as it looks after some use.
var discordFolder = []string{"000003.log", "000005.ldb", "000007.ldb", "000123.ldb", "CURRENT", "LOCK", "LOG", "LOG.old", "MANIFEST-000001"}

// Listed by name (NTFS, and any program that sorts), the bait comes first.
func TestInnerFirstByName(t *testing.T) {
	for _, n := range innerNames(config.UserInfo{Variant: "abc123"}, "inner-discord")[:5] {
		listed := append([]string{n}, discordFolder...)
		sort.Slice(listed, func(i, j int) bool { return strings.ToUpper(listed[i]) < strings.ToUpper(listed[j]) })
		if listed[0] != n || !listsBefore(listed, n, innerRival) {
			t.Errorf("%s: %v", n, listed)
		}
	}
}

// hashOrder lists names the way a hashed folder does (APFS, ext4): by a
// hash of the name, here a fixed one.
func hashOrder(names []string) []string {
	out := append([]string(nil), names...)
	h := func(s string) string { b := sha256.Sum256([]byte(s)); return string(b[:]) }
	sort.Slice(out, func(i, j int) bool { return h(out[i]) < h(out[j]) })
	return out
}

// Where the folder lists by a hash of the name, the name is picked by
// trying: the one kept lists before every real table and log file, and
// what was made to try is gone again.
func TestInnerPickInHashedFolder(t *testing.T) {
	wintest.NeedsWindows(t, "a try is made in a folder held open the way ABA plants (OnHeldDir)")
	home := t.TempDir()
	dir := filepath.Join(home, "leveldb")
	os.Mkdir(dir, 0o700)
	for _, n := range discordFolder {
		os.WriteFile(filepath.Join(dir, n), []byte("real"), 0o600)
	}
	u := config.UserInfo{Variant: "abc123"}
	asPersonHome(t, home, &u) // (as root, the tries are made as the person)
	old := probeInner
	defer func() { probeInner = old }()
	tries := 0
	probeInner = func(u config.UserInfo, d, name string) ([]string, error) {
		tries++
		listed, err := old(u, d, name) // (made and removed for real)
		return hashOrder(listed), err
	}
	n := pickInner(u, dir, innerNames(u, "inner-discord"))
	if n == "" {
		t.Fatal("no name")
	}
	all := hashOrder(append([]string{n}, discordFolder...))
	if !listsBefore(all, n, innerRival) {
		t.Fatalf("%s isn't first: %v (after %d tries)", n, all, tries)
	}
	if left, _ := os.ReadDir(dir); len(left) != len(discordFolder) {
		t.Fatalf("the tries left files behind: %v", left)
	}
	// A folder where no name can come first (a rival that always lists
	// first): still planted, under the first free name.
	probeInner = func(u config.UserInfo, d, name string) ([]string, error) {
		return append([]string{"000003.log"}, name), nil
	}
	if got := pickInner(u, dir, innerNames(u, "inner-discord")); got != innerNames(u, "inner-discord")[0] {
		t.Fatalf("fallback: %q", got)
	}
}

// innerHome is a made-up home with Discord installed and its login folder
// made (Discord's real files in it), and the inner bait for it.
func innerHome(t *testing.T, installed, used bool) (config.UserInfo, Spec, string) {
	t.Helper()
	home := t.TempDir()
	u := config.UserInfo{Profile: home, Desktop: filepath.Join(home, "Desktop"), Documents: filepath.Join(home, "Documents"),
		RoamingAppData: filepath.Join(home, "roaming"), LocalAppData: filepath.Join(home, "local"), Variant: "abc123"}
	if runtime.GOOS == "linux" {
		u.RoamingAppData, u.LocalAppData = filepath.Join(home, ".config"), filepath.Join(home, ".local", "share")
	}
	s, ok := ByID("inner-discord")
	if !ok || s.Within == nil || s.Experimental != InnerDiscord {
		t.Fatalf("inner-discord: %+v", s)
	}
	host := filepath.Join(home, "apps", "Discord", "Discord")
	s.Host = func(config.UserInfo) []string { return []string{host} } // (not the real install places)
	if installed {
		os.MkdirAll(filepath.Dir(host), 0o755)
		os.WriteFile(host, []byte("app"), 0o755)
	}
	dir := s.Within(u)
	if !strings.HasPrefix(dir, home) || !strings.HasSuffix(filepath.ToSlash(dir), "discord/Local Storage/leveldb") {
		t.Fatalf("folder %s", dir)
	}
	if used {
		os.MkdirAll(dir, 0o700)
		for _, n := range discordFolder {
			os.WriteFile(filepath.Join(dir, n), []byte("discord's own "+n), 0o600)
		}
	}
	asPersonHome(t, home, &u)
	return u, s, dir
}

// snapshot is every file of dir and what it holds.
func snapshot(t *testing.T, dir string) map[string]string {
	out := map[string]string{}
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
		out[e.Name()] = string(b)
	}
	return out
}

// Planted beside Discord's files: one new file, first in line, a fake token
// in it; Discord's own files untouched. Removed: exactly that file, the
// folder and Discord's files stay.
func TestPlantAndRemoveInner(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows plants through its own guard (lab)")
	}
	u, s, dir := innerHome(t, true, true)
	before := snapshot(t, dir)
	bs, err := PlantInner(s, u, NewGen())
	if err != nil {
		t.Fatal(err)
	}
	if len(bs.Files) != 1 || len(bs.CreatedDirs) != 0 || !bs.Files[0].Created || !bs.Files[0].Audit {
		t.Fatalf("%+v", bs)
	}
	p := bs.Files[0].Path
	name := filepath.Base(p)
	if filepath.Dir(p) != dir || LevelDBParses(name) || !strings.HasPrefix(name, "000000-") {
		t.Fatalf("planted %s", p)
	}
	b, err := os.ReadFile(p)
	if err != nil || !bytes.Contains(b, []byte("_https://discord.com\x00\x01token\x01\"dQw4w9WgXcQ:")) {
		t.Fatalf("no fake token in it: %q %v", b, err)
	}
	after := snapshot(t, dir)
	if len(after) != len(before)+1 {
		t.Fatalf("files: %v", after)
	}
	for n, c := range before {
		if after[n] != c {
			t.Errorf("Discord's %s changed", n)
		}
	}
	if !InnerFirst(bs) {
		// APFS lists by a hash of the name: the tries find a first name.
		// Linux depends on the file system: ext4 hashes too, Btrfs, XFS
		// and Docker's overlay list in the order files were made (a new
		// file comes last), tmpfs newest first.
		if runtime.GOOS == "darwin" {
			t.Errorf("not first in APFS's own order: %v", after)
		} else {
			t.Logf("not first in this file system's own order (%s): the name sort puts it first", runtime.GOOS)
		}
	}
	if err := Remove(bs, u); err != nil {
		t.Fatal(err)
	}
	if got := snapshot(t, dir); len(got) != len(before) {
		t.Fatalf("after removing: %v", got)
	}
	for n, c := range before {
		if got := snapshot(t, dir); got[n] != c {
			t.Errorf("Discord's %s changed by the removal", n)
		}
	}
}

// Nothing is planted where Discord isn't installed, or hasn't made its
// folder (and ABA never makes it).
func TestInnerNeedsDiscord(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows plants through its own guard (lab)")
	}
	u, s, dir := innerHome(t, false, true)
	before := snapshot(t, dir)
	if _, err := PlantInner(s, u, NewGen()); !errors.Is(err, ErrInnerNotReady) {
		t.Fatalf("not installed: %v", err)
	}
	if got := snapshot(t, dir); len(got) != len(before) {
		t.Fatalf("planted without Discord: %v", got)
	}
	u, s, dir = innerHome(t, true, false)
	if _, err := PlantInner(s, u, NewGen()); !errors.Is(err, ErrInnerNotReady) {
		t.Fatalf("no folder: %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ABA made Discord's folder")
	}
	if _, err := os.Lstat(filepath.Dir(dir)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ABA made Discord's Local Storage folder")
	}
	// (setup never offers it: the service plants it while the switch is on)
	for _, a := range Plan(u, nil) {
		if a.Spec.ID == s.ID && (a.Available || !strings.Contains(a.Reason, InnerDiscord)) {
			t.Fatalf("offered by setup: %+v", a)
		}
	}
}

// A name that's taken (by anything) is never written over: the next one is
// used; and the folder made a link isn't planted in.
func TestInnerNeverOverAFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows plants through its own guard (lab)")
	}
	u, s, dir := innerHome(t, true, true)
	names := innerNames(u, s.ID)
	mine := filepath.Join(dir, names[0])
	os.WriteFile(mine, []byte("not ABA's"), 0o600)
	bs, err := PlantInner(s, u, NewGen())
	if err != nil {
		t.Fatal(err)
	}
	if bs.Files[0].Path == mine {
		t.Fatal("planted over a file that was there")
	}
	if b, _ := os.ReadFile(mine); string(b) != "not ABA's" {
		t.Fatal("the file that was there changed")
	}
	Remove(bs, u)
	if b, _ := os.ReadFile(mine); string(b) != "not ABA's" {
		t.Fatal("removed a file that wasn't ABA's")
	}
	// The folder swapped for a link: not planted through it.
	real := dir + "-elsewhere"
	os.Rename(dir, real)
	if err := os.Symlink(real, dir); err != nil {
		t.Skip(err)
	}
	if _, err := PlantInner(s, u, NewGen()); !errors.Is(err, ErrInnerNotReady) {
		t.Fatalf("through a link: %v", err)
	}
}

// Planted again at once the first time the app deletes it, then after 1,
// 2, 4… minutes (at most innerMaxWait), from nothing again after a quiet
// day.
func TestInnerReplantBackoff(t *testing.T) {
	now := time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)
	bs := &config.BaitState{}
	if w := InnerWait(bs, now); w != 0 {
		t.Fatalf("first: %v", w)
	}
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute}
	for i, w := range want {
		NoteInnerReplant(bs, now)
		if got := InnerWait(bs, now); got != w {
			t.Fatalf("after %d re-plants: %v, want %v", i+1, got, w)
		}
		if got := InnerWait(bs, now.Add(w)); got != 0 {
			t.Fatalf("after waiting %v: %v", w, got)
		}
		now = now.Add(w)
	}
	for i := 0; i < 30; i++ {
		NoteInnerReplant(bs, now)
	}
	if got := InnerWait(bs, now); got != innerMaxWait {
		t.Fatalf("cap: %v", got)
	}
	if bs.Replants != 34 || bs.ReplantStreak != 34 {
		t.Fatalf("counted %d, %d in a row", bs.Replants, bs.ReplantStreak)
	}
	// A quiet day: at once again, and the streak starts over (the total
	// stays, for the test).
	later := now.Add(innerQuiet)
	if got := InnerWait(bs, later); got != 0 {
		t.Fatalf("after a quiet day: %v", got)
	}
	NoteInnerReplant(bs, later)
	if bs.ReplantStreak != 1 || bs.Replants != 35 {
		t.Fatalf("after a quiet day: %d in a row, %d in all", bs.ReplantStreak, bs.Replants)
	}
}

// The catalog has the inner baits on every system, each experimental and
// off by default, for every Discord app (Linux: Flatpak and Snap too).
func TestInnerInEveryCatalog(t *testing.T) {
	b, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	defer usePlaces(inUseFile, runtime.GOOS)
	want := map[string][]string{
		"windows": {"inner-discord", "inner-discord-ptb", "inner-discord-canary"},
		"darwin":  {"inner-discord", "inner-discord-ptb", "inner-discord-canary"},
		"linux":   {"inner-discord", "inner-discord-ptb", "inner-discord-canary", "inner-discord-flatpak", "inner-discord-snap"},
	}
	for goos, ids := range want {
		usePlaces(p, goos)
		got := map[string]bool{}
		for _, s := range InnerSpecs(InnerDiscord) {
			got[s.ID] = true
			if s.Default || len(s.OwnerExes) == 0 || s.Signer == "" || s.Host == nil {
				t.Errorf("%s %s: %+v", goos, s.ID, s)
			}
		}
		for _, id := range ids {
			if !got[id] {
				t.Errorf("%s: no %s", goos, id)
			}
		}
		if len(got) != len(ids) {
			t.Errorf("%s: %v", goos, got)
		}
	}
}
