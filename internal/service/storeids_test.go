package service

import (
	"path/filepath"
	"testing"
	"time"
)

// fakeDisk is names -> identities, as a volume would answer for them.
type fakeDisk struct {
	ids   map[string]string
	asked map[string]int
}

func (d *fakeDisk) id(p string) (string, bool) {
	if d.asked == nil {
		d.asked = map[string]int{}
	}
	d.asked[p]++
	id, ok := d.ids[p]
	return id, ok
}

func storeIDsOn(d *fakeDisk, files, dirs []string, now time.Time) *storeIDs {
	x := &storeIDs{}
	x.set(storeLook{
		files:  func() []string { return files },
		dirs:   func() []string { return dirs },
		fileID: d.id, dirID: d.id, nameID: d.id,
		skip: func(p string) bool { return filepath.Base(p) == "bait" },
	}, now)
	return x
}

// A real store file opened by another name (a short name, a hard link in
// another folder, a folder link) is known by its identity; anything else
// isn't, and is asked about once in storeIDsMiss.
func TestStoreIDsKnowAFileByAnyName(t *testing.T) {
	ld := filepath.Join("C:", "U", "Chrome", "User Data", "Default", "Login Data")
	bait := filepath.Join("C:", "U", "Chrome", "User Data", "Default", "bait")
	d := &fakeDisk{ids: map[string]string{
		ld:   "v1-100",
		bait: "v1-200",
		filepath.Join("C:", "U", "Chrome", "USERDA~1", "Default", "LOGIND~1"): "v1-100", // a short name
		filepath.Join("C:", "U", "Downloads", "x.db"):                         "v1-100", // a hard link
		filepath.Join("C:", "U", "Downloads", "y.db"):                         "v1-200", // a link to the bait
		filepath.Join("C:", "U", "notes.txt"):                                 "v1-300",
	}}
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	x := storeIDsOn(d, []string{ld, bait}, nil, now)
	for _, name := range []string{
		filepath.Join("C:", "U", "Chrome", "USERDA~1", "Default", "LOGIND~1"),
		filepath.Join("C:", "U", "Downloads", "x.db"),
	} {
		if p, ok := x.which(name, now); !ok || p != ld {
			t.Errorf("%s: %q %v, want %s", name, p, ok, ld)
		}
	}
	for _, name := range []string{
		filepath.Join("C:", "U", "Downloads", "y.db"), // a bait: the bait watch's, not real data
		filepath.Join("C:", "U", "notes.txt"),
		filepath.Join("C:", "U", "gone.txt"),
	} {
		if p, ok := x.which(name, now); ok {
			t.Errorf("%s taken for %s", name, p)
		}
	}
	// (the name itself is asked which file it is each time, so a name made
	// again for another file isn't passed over; its folders aren't)
	notes, up := filepath.Join("C:", "U", "notes.txt"), filepath.Join("C:", "U")
	before := d.asked[up]
	x.which(notes, now.Add(time.Second))
	if d.asked[up] != before {
		t.Error("a name just found to be none of them was looked into again at once")
	}
	x.which(notes, now.Add(storeIDsMiss+time.Second))
	if d.asked[up] == before {
		t.Error("a name found to be none of them was never looked into again")
	}
	// The same name made again for Login Data (a link) within storeIDsMiss.
	d.ids[notes] = "v1-100"
	if p, ok := x.which(notes, now.Add(storeIDsMiss+1500*time.Millisecond)); !ok || p != ld {
		t.Errorf("a name made again for Login Data at once: %q %v", p, ok)
	}
}

// The browser makes Login Data anew (a new file renamed over the old one,
// a new identity): a link to the new file is known once the identities are
// taken again, which a miss does when they're older than storeIDsFresh; a
// link to the old file still reaches the old passwords, and counts for
// storeIDsRetired.
func TestStoreIDsFollowARewrittenFile(t *testing.T) {
	ld := filepath.Join("C:", "U", "Edge", "User Data", "Default", "Login Data")
	oldLink := filepath.Join("C:", "U", "Downloads", "old.db")
	newLink := filepath.Join("C:", "U", "Downloads", "new.db")
	d := &fakeDisk{ids: map[string]string{ld: "v1-100", oldLink: "v1-100"}}
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	x := storeIDsOn(d, []string{ld}, nil, now)

	// Rename-over: Login Data is file 500 now; a link is made to it.
	d.ids[ld], d.ids[newLink] = "v1-500", "v1-500"
	soon := now.Add(time.Second)
	if p, ok := x.which(newLink, soon); ok {
		t.Errorf("found %s before the identities were taken again (they were fresh)", p)
	}
	later := now.Add(storeIDsFresh + time.Second)
	if p, ok := x.which(newLink, later); !ok || p != ld {
		t.Errorf("the new file by a link: %q %v", p, ok)
	}
	if p, ok := x.which(oldLink, later); !ok || p != ld {
		t.Errorf("the old file by a link, just after: %q %v", p, ok)
	}
	// A day after it stopped being Login Data, the old file is no longer it
	// (taken again on the next miss).
	dayOn := later.Add(storeIDsRetired + time.Minute)
	x.which(filepath.Join("C:", "U", "nothing"), dayOn)
	x.index(dayOn)
	if p, ok := x.which(oldLink, dayOn.Add(storeIDsFresh+time.Second)); ok {
		t.Errorf("the old file still counts a day on: %s", p)
	}
}

// (test case 5) Made anew by a rename over it, a link made at once and read
// only through the link, while the identities are fresh: the file is newer
// than them (made, renamed or linked since: Windows' ChangeTime), so they're
// taken again at once. A file older than them isn't a reason to.
func TestStoreIDsHearAFileMadeAnewAtOnce(t *testing.T) {
	ld := filepath.Join("C:", "U", "Chrome", "User Data", "Default", "Login Data")
	link := filepath.Join("C:", "U", "Downloads", "only.db")
	other := filepath.Join("C:", "U", "old.txt")
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	d := &fakeDisk{ids: map[string]string{ld: "v1-100", other: "v1-300"}}
	changed := map[string]time.Time{other: now.Add(-time.Hour)}
	x := &storeIDs{}
	indexed := 0
	x.set(storeLook{
		files:  func() []string { indexed++; return []string{ld} },
		fileID: d.id, nameID: d.id,
		changed: func(p string) (time.Time, bool) { c, ok := changed[p]; return c, ok },
	}, now)
	soon := now.Add(time.Second)
	x.which(filepath.Join("C:", "U", "nothing"), soon) // (a miss just now: the identities are fresh)
	n := indexed
	if _, ok := x.which(other, soon); ok || indexed != n {
		t.Errorf("an older file: taken %v, identities taken again %d times", ok, indexed-n)
	}
	d.ids[ld], d.ids[link] = "v1-500", "v1-500"
	changed[link] = soon.Add(200 * time.Millisecond)
	if p, ok := x.which(link, soon.Add(300*time.Millisecond)); !ok || p != ld {
		t.Errorf("made anew and read at once through a link: %q %v", p, ok)
	}
}

// (h) Renamed first, read after: a file keeps its identity under a new
// name, and a watched folder renamed with everything in it (a wallet's
// folder) still is the wallet: a file in it, even one the last look didn't
// see, is that file in the watched folder.
func TestStoreIDsFollowARename(t *testing.T) {
	wallet := filepath.Join("C:", "U", "Ext", "nkbihfbeogaeaoehlefnkodbefgpgknn")
	walletLog := filepath.Join(wallet, "000003.log")
	ld := filepath.Join("C:", "U", "Chrome", "User Data", "Default", "Login Data")
	d := &fakeDisk{ids: map[string]string{wallet: "v1-10", walletLog: "v1-11", ld: "v1-12"}}
	now := time.Date(2026, 12, 10, 18, 0, 0, 0, time.UTC)
	x := storeIDsOn(d, []string{walletLog, ld}, []string{wallet}, now)

	// The folder renamed; a file written in it since; Login Data moved.
	moved := filepath.Join("C:", "U", "Temp", "w")
	delete(d.ids, wallet)
	delete(d.ids, walletLog)
	delete(d.ids, ld)
	d.ids[moved] = "v1-10"
	d.ids[filepath.Join(moved, "000003.log")] = "v1-11"
	d.ids[filepath.Join(moved, "000004.log")] = "v1-13"
	d.ids[filepath.Join("C:", "U", "Temp", "ld")] = "v1-12"
	later := now.Add(time.Minute)
	for name, want := range map[string]string{
		filepath.Join(moved, "000003.log"):     walletLog,
		filepath.Join(moved, "000004.log"):     filepath.Join(wallet, "000004.log"),
		filepath.Join("C:", "U", "Temp", "ld"): ld,
	} {
		if p, ok := x.which(name, later); !ok || p != want {
			t.Errorf("%s: %q %v, want %s", name, p, ok, want)
		}
	}
	other := filepath.Join("C:", "U", "Temp", "other.txt")
	d.ids[other] = "v1-99"
	if p, ok := x.which(other, later); ok {
		t.Errorf("a file beside the moved folder taken for %s", p)
	}
}
