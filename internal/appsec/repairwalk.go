package appsec

import (
	"errors"
	"fmt"
	"time"
)

// The repair's walk over the runtime's folder, apart from the Windows calls
// (runtimefix_windows.go gives it handles; the tests give it a made-up
// folder), so what it may touch is tested on every system.

// repairObj is one open file or folder of the walk.
type repairObj interface {
	// Path is where it is: its parent's path, a backslash and its name.
	Path() string
	Dir() bool
	// Redirect: a link or junction (anything that leads to another name),
	// or a file with more than one name (a hard link to a file elsewhere).
	Redirect() bool
}

// repairFS is what the walk needs. Everything below the root is opened by
// name relative to its (open) folder, never by path and never through a
// link.
type repairFS interface {
	OpenRoot(root string) (repairObj, error)
	Open(dir repairObj, name string) (repairObj, error)
	// List gives the names in an open folder.
	List(dir repairObj) ([]string, error)
	// Fix puts the owner and access list of obj right, inheriting from
	// parent (nil: the root, which inherits from the folder above it). It
	// reports whether anything changed.
	Fix(obj, parent repairObj) (bool, error)
	Close(obj repairObj)
}

// RepairReport is what a repair did.
type RepairReport struct {
	Root    string   `json:"root"`
	Checked int      `json:"checked"`
	Changed []string `json:"changed,omitempty"` // whose owner or access list was put right
}

// Limits of the walk: the runtime's folder holds a few thousand files at
// most (a version or two, each ~300 files); far more means something
// else is going on.
const (
	maxRepairItems = 100000
	maxRepairDepth = 32
	maxRepairTime  = 5 * time.Minute
)

// repairTree puts the owner and access list of root and everything in it
// right. First it looks at all of it and changes nothing if any of it is a
// link or junction; then, top down, each folder is put right before what's
// in it is opened, so from then on only administrators can add to it.
func repairTree(fsys repairFS, root string) (RepairReport, error) {
	rep := RepairReport{Root: root}
	if !plainAbs(root) {
		return rep, fmt.Errorf("%w: %s isn't a plain path", ErrUntrustedRuntime, root)
	}
	deadline := time.Now().Add(maxRepairTime)
	if err := walkTree(fsys, root, deadline, func(obj, parent repairObj) error { return nil }); err != nil {
		return rep, err
	}
	err := walkTree(fsys, root, deadline, func(obj, parent repairObj) error {
		rep.Checked++
		changed, err := fsys.Fix(obj, parent)
		if err != nil {
			return fmt.Errorf("%s: %w", obj.Path(), err)
		}
		if changed {
			rep.Changed = append(rep.Changed, obj.Path())
		}
		return nil
	})
	return rep, err
}

// walkTree calls visit for root and then for everything in it, a folder
// before what's in it, refusing links and junctions, names that could
// lead outside, and anything not inside root.
func walkTree(fsys repairFS, root string, deadline time.Time, visit func(obj, parent repairObj) error) error {
	count := 0
	one := func(obj, parent repairObj) error {
		if obj.Redirect() {
			return &RuntimeError{Kind: KindLink, Path: obj.Path(), Err: fmt.Errorf("%s: %w: ABA doesn't follow it", obj.Path(), ErrLink)}
		}
		if !InsideRoot(root, obj.Path()) {
			return fmt.Errorf("%s isn't inside %s", obj.Path(), root)
		}
		if count++; count > maxRepairItems {
			return fmt.Errorf("%s holds more than %d files and folders", root, maxRepairItems)
		}
		if time.Now().After(deadline) {
			return errors.New("the repair took too long")
		}
		return visit(obj, parent)
	}
	r, err := fsys.OpenRoot(root)
	if err != nil {
		return err
	}
	defer fsys.Close(r)
	if r.Path() != root {
		return fmt.Errorf("opened %s for %s", r.Path(), root)
	}
	if err := one(r, nil); err != nil {
		return err
	}
	if !r.Dir() {
		return fmt.Errorf("%s isn't a folder", root)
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
			err = one(c, dir)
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
	return walk(r, 0)
}
