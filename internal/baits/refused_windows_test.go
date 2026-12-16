package baits

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// What Windows answers when it doesn't let ABA make a bait (issue #116) is
// a refusal: the bait waits. Anything else (the disk full, the name taken,
// a junction on the way, an error that didn't come from making the file)
// is still a real error.
func TestRefusedOnWindows(t *testing.T) {
	for _, e := range []windows.Errno{windows.ERROR_FILE_NOT_FOUND, windows.ERROR_PATH_NOT_FOUND, windows.ERROR_ACCESS_DENIED,
		windows.ERROR_VIRUS_INFECTED, windows.ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING, windows.ERROR_CLOUD_FILE_ACCESS_DENIED} {
		if !refusedErrno(fmt.Errorf("x: %w", e)) {
			t.Errorf("%v (%d) isn't a refusal", e, e)
		}
		if !Refused(fmt.Errorf("planting: %w", refusal{fmt.Errorf("x: %w", e)})) {
			t.Errorf("refusal of %v not Refused", e)
		}
		// The same error from anything but making the file is a real one.
		if Refused(fmt.Errorf("x: %w", e)) {
			t.Errorf("a bare %v is Refused", e)
		}
	}
	for _, e := range []windows.Errno{windows.ERROR_DISK_FULL, windows.ERROR_FILE_EXISTS, windows.ERROR_ALREADY_EXISTS,
		windows.ERROR_SHARING_VIOLATION, windows.ERROR_INVALID_NAME} {
		if refusedErrno(e) {
			t.Errorf("%v (%d) taken for a refusal", e, e)
		}
	}
	if !Refused(fmt.Errorf(`C:\Users\bob\Documents %w (%w)`, ErrNoUserFolder, windows.ERROR_FILE_NOT_FOUND)) {
		t.Error("a missing Documents isn't Refused")
	}
	if Refused(nil) || Refused(ErrRedirect) || Refused(&fs.PathError{Op: "mkdir", Path: "/x", Err: windows.ERROR_DISK_FULL}) {
		t.Error("a real error taken for a refusal")
	}
}

// Documents isn't there (moved to OneDrive that isn't set up here, or to a
// drive that's gone): the bait waits, and ABA doesn't make Documents, or
// the folder it was moved into, in its place.
func TestMissingDocumentsIsntMadeAndTheBaitWaits(t *testing.T) {
	spec, _ := ByID("keepass")
	for name, rel := range map[string]string{"Documents gone": "Documents", "OneDrive not set up": `OneDrive\Documents`} {
		t.Run(name, func(t *testing.T) {
			u := testUser(t)
			os.RemoveAll(u.Documents)
			u.Documents = filepath.Join(u.Profile, rel)
			bs, err := Create(spec, u, NewGen())
			if err == nil || !Refused(err) || !errors.Is(err, ErrNoUserFolder) {
				t.Fatalf("Create = %v, want a refusal for the missing folder", err)
			}
			if !strings.Contains(err.Error(), filepath.Join(u.Profile, strings.Split(rel, `\`)[0])) {
				t.Errorf("error doesn't name the missing folder: %v", err)
			}
			if bs != nil && (len(bs.Files) > 0 || len(bs.CreatedDirs) > 0) {
				t.Fatalf("something was made: %+v", bs)
			}
			if !Discard(bs, u) {
				t.Fatal("nothing to discard, yet Discard says something stays")
			}
			if _, err := os.Stat(filepath.Join(u.Profile, strings.Split(rel, `\`)[0])); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("ABA made the person's own folder: %v", err)
			}
			// A decoy app's folders are still made as before.
			brave, _ := ByID("brave")
			if bs, err := Create(brave, u, NewGen()); err != nil && !strings.Contains(err.Error(), "audit rule") {
				t.Fatalf("a decoy app's folders weren't made: %v", err)
			} else if bs == nil || len(bs.CreatedDirs) == 0 {
				t.Fatalf("decoy: %+v", bs)
			}
		})
	}
	// Windows didn't say where Documents is at all: the same.
	u := testUser(t)
	u.Documents = ""
	if _, err := Create(spec, u, NewGen()); !Refused(err) {
		t.Fatalf("no Documents: %v", err)
	}
	// Moved outside the profile (D:\Documents) and not there now: the same.
	u = testUser(t)
	u.SID = "S-1-5-21-1-2-3-1001" // (a root outside the profile is one of the person's own: needs an owner)
	u.Documents = filepath.Join(filepath.Dir(u.Profile), "D-drive", "Documents")
	f := newFS(u)
	if _, err := f.mkdirAll(u.Documents); !Refused(err) || !errors.Is(err, ErrNoUserFolder) {
		t.Fatalf("missing moved Documents: %v", err)
	}
}

// Something filtering the file system doesn't let the file be made in a
// folder that opened fine (Controlled folder access answers "The system
// cannot find the file specified"; here a deny rule on creating files):
// that's a refusal, not a failure, and nothing is left behind.
func TestFileNotLetMadeIsARefusal(t *testing.T) {
	u := testUser(t)
	sd, err := windows.SecurityDescriptorFromString("D:P(D;;0x2;;;WD)(A;OICI;FA;;;WD)") // no "create files" for anyone
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(u.Documents, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		open, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
		d, _, _ := open.DACL()
		windows.SetNamedSecurityInfo(u.Documents, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, d, nil)
	})
	spec, _ := ByID("seed-phrase")
	bs, err := Create(spec, u, NewGen())
	if !Refused(err) || !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		t.Fatalf("Create = %v, want a refusal", err)
	}
	if !Discard(bs, u) {
		t.Fatal("Discard: something stays")
	}
	if ents, _ := os.ReadDir(u.Documents); len(ents) != 0 {
		t.Fatalf("left in Documents: %v", ents)
	}
}
