//go:build !windows

package classify

// LooksFirst reports whether image opens a file once only to look at it
// before it opens it to read it, in a way that takes a bait's instant
// guard down (see rules_windows.go). Only Windows has such a guard.
func (c *Classifier) LooksFirst(image string) bool { return false }
