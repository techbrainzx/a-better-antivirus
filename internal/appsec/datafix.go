package appsec

// Putting ABA's own data folder (C:\ProgramData\FileAccessMonitor) back to
// administrators only, after it was opened up to someone else.
//
// The case that prompted it: a person opened the folder in File Explorer,
// Windows said "You don't currently have permission to access this folder",
// they pressed Continue, and Windows (as an administrator, on their behalf)
// gave their account full control of the folder and everything that
// inherits from it. From then on any program running as them could change
// ABA's settings, so the elevated app rightly refused to open
// (CheckAdminOnly). The repair here only ever TAKES AWAY: from every file
// and folder in the data folder it removes the access entries that let
// someone other than SYSTEM, Administrators or TrustedInstaller change it,
// gives anything owned by someone else to Administrators, and takes out
// links and second names (ABA never makes either there). It never adds a
// right, never follows a link, works on the one fixed folder
// (paths.DataDir, from the machine's settings: it takes no path), and goes
// one name at a time through open handles, so nothing swapped meanwhile can
// send it elsewhere. Anyone may ask for it (a click on the page, which a
// program running as the person can make too): all it can do is close the
// folder again.
//
// The walk (here) is tested on every system with a made-up folder; the
// Windows calls are in datafix_windows.go.

import (
	"errors"
	"fmt"
	"time"
)

// ErrDataFolderForeign: the data folder itself belongs to someone other than
// an administrator (someone made it, or took it over). The repair doesn't
// adopt it: Setup moves such a folder aside and starts a new one
// (config.claimDir).
var ErrDataFolderForeign = errors.New("ABA's data folder belongs to someone other than an administrator")

// DataRepairReport is what a repair of the data folder found and did.
type DataRepairReport struct {
	Root    string `json:"root"`
	Checked int    `json:"checked"`
	// Opened: what had access entries letting someone else change it (they
	// were removed).
	Opened []string `json:"opened,omitempty"`
	// Foreign: what someone other than an administrator owned (made while
	// the folder was open, most likely); now owned by Administrators.
	Foreign []string `json:"foreign,omitempty"`
	// Removed: links and second names of files elsewhere, taken out (only
	// the entry in ABA's folder: never what it led to).
	Removed []string `json:"removed,omitempty"`
}

// Changed reports whether the repair changed anything.
func (r DataRepairReport) Changed() bool {
	return len(r.Opened)+len(r.Foreign)+len(r.Removed) > 0
}

// Touched reports whether p (or a folder it is in) was open to someone else,
// owned by someone else, or a link: what was in it may have been changed by
// a program running as the person.
func (r DataRepairReport) Touched(p string) bool {
	for _, l := range [][]string{r.Opened, r.Foreign, r.Removed} {
		for _, q := range l {
			if InsideRoot(q, p) {
				return true
			}
		}
	}
	return false
}

// Tightened is what tightening one file or folder did.
type Tightened struct {
	// Opened: access entries for someone else that let them change it were
	// removed. Foreign: its owner was someone else (now Administrators).
	Opened, Foreign bool
}

// dataFS is what the data folder's repair needs. Everything below the root
// is opened by name relative to its (open) folder, never by path and never
// through a link.
type dataFS interface {
	OpenRoot(root string) (repairObj, error)
	Open(dir repairObj, name string) (repairObj, error)
	List(dir repairObj) ([]string, error)
	// TrustedOwner: obj is owned by SYSTEM, Administrators or
	// TrustedInstaller.
	TrustedOwner(obj repairObj) (bool, error)
	// Tighten removes the access entries letting someone other than the
	// trusted accounts change obj, and gives it to Administrators if
	// someone else owns it. Nothing is ever added.
	Tighten(obj repairObj) (Tightened, error)
	// Remove takes the entry name out of dir: a link or a second name of a
	// file (only the entry itself).
	Remove(dir repairObj, name string) error
	Close(obj repairObj)
}

// repairData tightens root and everything in it, top down: each folder is
// closed before what's in it is opened, so from then on only
// administrators can add to it.
func repairData(fsys dataFS, root string) (DataRepairReport, error) {
	rep := DataRepairReport{Root: root}
	if !plainAbs(root) {
		return rep, fmt.Errorf("%s isn't a plain path", root)
	}
	deadline := time.Now().Add(maxRepairTime)
	r, err := fsys.OpenRoot(root)
	if err != nil {
		return rep, err
	}
	defer fsys.Close(r)
	if r.Path() != root {
		return rep, fmt.Errorf("opened %s for %s", r.Path(), root)
	}
	if r.Redirect() || !r.Dir() {
		return rep, fmt.Errorf("%s: %w", root, ErrLink)
	}
	ok, err := fsys.TrustedOwner(r)
	if err != nil {
		return rep, fmt.Errorf("%s: %w", root, err)
	}
	if !ok {
		return rep, fmt.Errorf("%s: %w", root, ErrDataFolderForeign)
	}
	count := 0
	tighten := func(obj repairObj) error {
		if !InsideRoot(root, obj.Path()) {
			return fmt.Errorf("%s isn't inside %s", obj.Path(), root)
		}
		if count++; count > maxRepairItems {
			return fmt.Errorf("%s holds more than %d files and folders", root, maxRepairItems)
		}
		if time.Now().After(deadline) {
			return errors.New("the repair took too long")
		}
		rep.Checked++
		t, err := fsys.Tighten(obj)
		if err != nil {
			return fmt.Errorf("%s: %w", obj.Path(), err)
		}
		if t.Opened {
			rep.Opened = append(rep.Opened, obj.Path())
		}
		if t.Foreign {
			rep.Foreign = append(rep.Foreign, obj.Path())
		}
		return nil
	}
	if err := tighten(r); err != nil {
		return rep, err
	}
	var walk func(dir repairObj, depth int) error
	walk = func(dir repairObj, depth int) error {
		if depth > maxRepairDepth {
			return fmt.Errorf("%s: too deep", dir.Path())
		}
		names, err := fsys.List(dir)
		if err != nil {
			return fmt.Errorf("%s: %w", dir.Path(), err)
		}
		for _, name := range names {
			if !plainName(name) {
				return fmt.Errorf("%s: odd name %q", dir.Path(), name)
			}
			c, err := fsys.Open(dir, name)
			if err != nil {
				return fmt.Errorf("%s\\%s: %w", dir.Path(), name, err)
			}
			if c.Redirect() {
				// Never ABA's: a link (or a second name of a file
				// elsewhere) put there while the folder was open. Only the
				// entry goes; what it leads to is never touched.
				fsys.Close(c)
				if err := fsys.Remove(dir, name); err != nil {
					return fmt.Errorf("%s\\%s: %w", dir.Path(), name, err)
				}
				rep.Removed = append(rep.Removed, dir.Path()+`\`+name)
				continue
			}
			err = tighten(c)
			if err == nil && c.Dir() {
				err = walk(c, depth+1)
			}
			fsys.Close(c)
			if err != nil {
				return err
			}
		}
		return nil
	}
	return rep, walk(r, 0)
}

// KeepACE reports whether the repair keeps an access entry: everything
// except an allow entry (inherit-only ones too: they'd reach what's made
// later) giving someone other than the trusted accounts a right to change
// things. Deny entries are always kept (they only take rights away).
func KeepACE(a ACE) bool {
	return !a.Allow || a.Mask&writeRights == 0 || TrustedSID(a.SID)
}

// writableError says who may change a file (CheckAdminOnly); it is an
// ErrWritable.
type writableError struct{ msg, path string }

func (e *writableError) Error() string { return e.msg }
func (e *writableError) Unwrap() error { return ErrWritable }
