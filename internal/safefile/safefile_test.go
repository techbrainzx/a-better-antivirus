package safefile

import (
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

func TestWords(t *testing.T) {
	for p, want := range map[string]string{
		`\\server\share\x.dll`: SkipRemote, `\\?\UNC\server\share\x.dll`: SkipRemote, `\Device\Mup\server\x.dll`: SkipRemote,
		`\\evil@SSL\DavWWWRoot\x.dll`: SkipRemote,
		`\\.\pipe\x`:                  SkipNoDrive, `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\x.dll`: SkipNoDrive,
		`\Device\CdRom0\x.dll`: SkipNoDrive, `\Device\HarddiskVolume9\x.dll`: SkipNoDrive,
	} {
		if got := NotLocalWord(p); got != want {
			t.Errorf("NotLocalWord(%q) = %q, want %q", p, got, want)
		}
	}
	for tag, want := range map[uint32]bool{0x9000001A: true, 0x9000101A: true, 0x9000F01A: true, 0xA000000C: false, 0xA0000003: false, 0: false} {
		if cloudTag(tag) != want {
			t.Errorf("cloudTag(%#x) = %v", tag, !want)
		}
	}
}

// How a file is read, by its attributes and reparse tag: a cloud or ProjFS
// placeholder whose contents are here is read as it is on disk; one whose
// contents aren't is left alone; `attrib +O` (OFFLINE) is just a mark.
func TestContents(t *testing.T) {
	const (
		offline = 0x1000
		onOpen  = 0x40000
		onData  = 0x400000
		archive = 0x20
	)
	for _, c := range []struct {
		name     string
		attrs    uint32
		tag      uint32
		skip     string
		filtered bool
	}{
		{"plain", archive, 0, "", false},
		{"attrib +O", archive | offline, 0, "", false},
		{"in-sync OneDrive file", archive | attrReparse, 0x9000001A, "", false},
		{"in-sync OneDrive file (CLOUD_3)", archive | attrReparse, 0x9000301A, "", false},
		{"online-only OneDrive file", archive | offline | onData | attrReparse, 0x9000001A, SkipCloud, false},
		{"partly here", attrReparse | onData, 0x9000601A, SkipCloud, false},
		{"ProjFS hydrated", attrReparse, projfsTag, "", false},
		{"ProjFS virtual", attrReparse | onData, projfsTag, SkipCloud, false},
		{"recall without a tag", onOpen, 0, SkipCloud, false},
		{"symbolic link", attrReparse, 0xA000000C, SkipLink, false},
		{"junction", attrReparse, 0xA0000003, SkipLink, false},
		{"reparse point of no known tag", attrReparse, 0, SkipLink, false},
		{"WOF", attrReparse, 0x80000017, "", true},
		{"dedup", attrReparse, 0x80000013, "", true},
		{"folder", attrDirectory, 0, SkipNotFile, false},
	} {
		if skip, filtered := contents(c.attrs, c.tag); skip != c.skip || filtered != c.filtered {
			t.Errorf("%s: contents = %q, %v; want %q, %v", c.name, skip, filtered, c.skip, c.filtered)
		}
	}
}

// A skipped look's signature: Unknown only for what the program can't
// cause itself; anything it can is taken as no signature.
func TestUnchecked(t *testing.T) {
	for skip, why := range map[string]string{
		SkipSlow: provenance.UncheckedSlow, SkipBusy: provenance.UncheckedBusy, SkipCloud: provenance.UncheckedCloud,
		SkipOldWin: provenance.UncheckedUnsupported, SkipCrashed: provenance.UncheckedError,
		SkipHeld: "", SkipLink: "", SkipStream: "", SkipGone: "", SkipFailed: "", SkipNotFile: "", SkipRemote: "", SkipNoDrive: "", "": "",
	} {
		r := Unchecked(skip)
		if r.Valid || r.Signed || r.Unknown != (why != "") || r.Unchecked != why || !strings.HasPrefix(r.Error, "not checked: ") {
			t.Errorf("Unchecked(%q) = %+v", skip, r)
		}
	}
}

func TestStampKey(t *testing.T) {
	s := Stamp{ID: "a", Size: 1, Changed: 2}
	if s.Key() != "" || s.Ident() == "" {
		t.Error("a file with no change journal kept")
	}
	s.USN = 9
	if s.Key() == "" || s.Key() == (Stamp{ID: "a", Size: 1, Changed: 2, USN: 10}).Key() {
		t.Error("USN not in the key")
	}
	if (Stamp{}).Ident() != "" {
		t.Error("no file, but an identity")
	}
}

// Calls given up on are capped: past MaxInFlight, a new one is refused at
// once instead of piling up threads.
func TestBoundedCap(t *testing.T) {
	stuck := make(chan struct{})
	for i := 0; i < MaxInFlight; i++ {
		if _, ok := Bounded(time.Millisecond, func() int { <-stuck; return 1 }); ok {
			t.Fatal("a stuck call came back")
		}
	}
	start := time.Now()
	logged := make(chan string, 4)
	SetLog(func(f string, a ...any) { logged <- f })
	defer SetLog(nil)
	loggedAt.Store(0)
	if _, why := BoundedWhy(time.Second, func() int { return 1 }); why != SkipBusy {
		t.Fatal("past the cap, a call ran")
	}
	if _, ok := Bounded(time.Second, func() int { return 1 }); ok {
		t.Fatal("past the cap, a call ran")
	}
	if len(logged) != 1 {
		t.Errorf("cap hit logged %d times, want once", len(logged))
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("past the cap, a call waited")
	}
	close(stuck)
	for i := 0; i < 100 && inFlight.Load() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if v, ok := Bounded(time.Second, func() int { return 7 }); !ok || v != 7 {
		t.Fatal("after the stuck calls ended, a call didn't run")
	}
}
