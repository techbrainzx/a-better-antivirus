package appsec

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// The person's account (File Explorer's "Continue" gave it full control).
const userSID = "S-1-5-21-1004336348-1177238915-682003330-1002"

// dataFake is the made-up folder of runtimefix_test.go with access lists
// and owners: what the data folder's repair reads and changes.
type dataFake struct {
	*fakeFS
	acl     map[string][]ACE
	owner   map[string]string
	removed []string
	// added: any access entry that wasn't there before (must stay empty).
	added []string
}

func (f *dataFake) TrustedOwner(obj repairObj) (bool, error) {
	return TrustedSID(f.owner[obj.Path()]), nil
}

func (f *dataFake) Tighten(obj repairObj) (Tightened, error) {
	p := obj.Path()
	var t Tightened
	var kept []ACE
	for _, a := range f.acl[p] {
		if KeepACE(a) {
			kept = append(kept, a)
		} else {
			t.Opened = true
		}
	}
	for _, a := range kept {
		if !slices.Contains(f.acl[p], a) {
			f.added = append(f.added, p)
		}
	}
	f.acl[p] = kept
	if o, ok := f.owner[p]; ok && !TrustedSID(o) {
		f.owner[p], t.Foreign = SIDAdministrators, true
	}
	return t, nil
}

func (f *dataFake) Remove(dir repairObj, name string) error {
	d := dir.(*fakeObj)
	delete(d.n.kids, name)
	f.removed = append(f.removed, d.path+`\`+name)
	return nil
}

const dataRoot = `C:\ProgramData\FileAccessMonitor`

// The folder after "Continue": the person's account may change the folder
// and everything that inherits from it; a file they made while it was open;
// a link to elsewhere planted in it.
func openedFolder() *dataFake {
	target := folder(map[string]*fakeNode{"secret.txt": file()})
	link := &fakeNode{redirect: true, kids: target.kids, dir: true}
	root := folder(map[string]*fakeNode{
		"config.json": file(),
		"evidence":    folder(map[string]*fakeNode{"a1.zip": file()}),
		"planted.txt": file(),
		"elsewhere":   link,
	})
	f := &dataFake{fakeFS: &fakeFS{roots: map[string]*fakeNode{dataRoot: root}}, acl: map[string][]ACE{}, owner: map[string]string{}}
	admins := []ACE{{Allow: true, Mask: 0x1f01ff, SID: SIDSystem}, {Allow: true, Mask: 0x1f01ff, SID: SIDAdministrators}}
	user := ACE{Allow: true, Mask: 0x1f01ff, SID: userSID}
	for _, p := range []string{dataRoot, dataRoot + `\config.json`, dataRoot + `\evidence`, dataRoot + `\evidence\a1.zip`, dataRoot + `\planted.txt`} {
		f.acl[p] = append(slices.Clone(admins), user)
		f.owner[p] = SIDAdministrators
	}
	// (reading is fine, and a deny entry only takes away: both stay)
	f.acl[dataRoot+`\config.json`] = append(f.acl[dataRoot+`\config.json`],
		ACE{Allow: true, Mask: 0x120089, SID: "S-1-5-32-545"}, ACE{Allow: false, Mask: 0x1f01ff, SID: "S-1-1-0"})
	f.owner[dataRoot+`\planted.txt`] = userSID
	return f
}

func TestRepairDataOnlyTightens(t *testing.T) {
	f := openedFolder()
	rep, err := repairData(f, dataRoot)
	if err != nil {
		t.Fatal(err)
	}
	if len(f.added) != 0 {
		t.Fatalf("entries added: %v", f.added)
	}
	for p, acl := range f.acl {
		for _, a := range acl {
			if a.SID == userSID {
				t.Errorf("%s: the person's entry is still there", p)
			}
		}
	}
	// what was only for reading, and the deny entry, are still there
	cfg := f.acl[dataRoot+`\config.json`]
	if !slices.Contains(cfg, ACE{Allow: true, Mask: 0x120089, SID: "S-1-5-32-545"}) || !slices.Contains(cfg, ACE{Allow: false, Mask: 0x1f01ff, SID: "S-1-1-0"}) {
		t.Errorf("config.json lost entries that change nothing: %v", cfg)
	}
	if len(cfg) != 4 {
		t.Errorf("config.json: %v", cfg)
	}
	if f.owner[dataRoot+`\planted.txt`] != SIDAdministrators || !slices.Equal(rep.Foreign, []string{dataRoot + `\planted.txt`}) {
		t.Errorf("owner %q, foreign %v", f.owner[dataRoot+`\planted.txt`], rep.Foreign)
	}
	if len(rep.Opened) != 5 || rep.Checked != 5 || !rep.Changed() {
		t.Errorf("report %+v", rep)
	}
	if !rep.Touched(dataRoot+`\config.json`) || !rep.Touched(dataRoot+`\evidence\a1.zip`) {
		t.Error("the files of a folder that was open count as touched")
	}
	// the link: only its entry is taken out, and nothing it leads to is opened
	if !slices.Equal(f.removed, []string{dataRoot + `\elsewhere`}) || !slices.Equal(rep.Removed, f.removed) {
		t.Errorf("removed %v (report %v)", f.removed, rep.Removed)
	}
	for _, p := range f.opened {
		if strings.Contains(p, "secret.txt") {
			t.Errorf("followed the link to %s", p)
		}
	}
	if f.open != 0 {
		t.Errorf("%d handles left open", f.open)
	}
	// a second run has nothing to do
	again, err := repairData(f, dataRoot)
	if err != nil || again.Changed() {
		t.Errorf("second run: %+v %v", again, err)
	}
}

func TestRepairDataRefuses(t *testing.T) {
	// a folder someone else owns: not adopted, nothing changed
	f := openedFolder()
	f.owner[dataRoot] = userSID
	if _, err := repairData(f, dataRoot); !errors.Is(err, ErrDataFolderForeign) {
		t.Errorf("foreign root: %v", err)
	}
	if len(f.fakeFS.opened) != 1 || f.acl[dataRoot][2].SID != userSID {
		t.Error("a foreign root was changed")
	}
	// the root itself a link (a junction to elsewhere)
	f = openedFolder()
	f.roots[dataRoot].redirect = true
	if _, err := repairData(f, dataRoot); !errors.Is(err, ErrLink) {
		t.Errorf("linked root: %v", err)
	}
	if len(f.acl[dataRoot]) != 3 {
		t.Error("a linked root was changed")
	}
	// only a plain path (it takes none from outside, but never one with .., a stream, or a share)
	for _, p := range []string{`C:\ProgramData\..\Windows`, `C:\ProgramData\FileAccessMonitor:x`, `\\server\share\FileAccessMonitor`, `ProgramData\FileAccessMonitor`, ``} {
		g := openedFolder()
		if _, err := repairData(g, p); err == nil || len(g.fakeFS.opened) != 0 {
			t.Errorf("%q: %v, opened %v", p, err, g.fakeFS.opened)
		}
	}
	// something that says it's elsewhere: stops before touching it
	f = openedFolder()
	f.roots[dataRoot].kids["evidence"].pathAs = `C:\Windows\System32`
	if _, err := repairData(f, dataRoot); err == nil {
		t.Error("went outside the folder")
	}
	for _, p := range f.fakeFS.fixed {
		t.Errorf("fixed %s", p)
	}
	if acl := f.acl[`C:\Windows\System32`]; acl != nil {
		t.Errorf("touched %v", acl)
	}
	// an odd name in a listing
	f = openedFolder()
	f.roots[dataRoot].badKids = []string{`..`}
	if _, err := repairData(f, dataRoot); err == nil {
		t.Error("an odd name went through")
	}
}

func TestKeepACE(t *testing.T) {
	for _, c := range []struct {
		a    ACE
		keep bool
	}{
		{ACE{Allow: true, Mask: 0x1f01ff, SID: SIDAdministrators}, true},
		{ACE{Allow: true, Mask: 0x1f01ff, SID: SIDSystem}, true},
		{ACE{Allow: true, Mask: 0x1f01ff, SID: SIDTrustedInstaller}, true},
		{ACE{Allow: true, Mask: 0x120089, SID: "S-1-5-32-545"}, true},                  // read
		{ACE{Allow: false, Mask: 0x1f01ff, SID: userSID}, true},                        // deny
		{ACE{Allow: true, Mask: 0x1f01ff, SID: userSID}, false},                        // full control
		{ACE{Allow: true, Mask: 0x2, SID: userSID}, false},                             // write data
		{ACE{Allow: true, Mask: 0x40000, SID: "S-1-5-11"}, false},                      // change permissions
		{ACE{Allow: true, InheritOnly: true, Mask: 0x10000000, SID: "S-1-3-0"}, false}, // CREATOR OWNER, all
	} {
		if KeepACE(c.a) != c.keep {
			t.Errorf("%+v: keep %v", c.a, !c.keep)
		}
	}
}
