package engine

import "testing"

// M1 itself: the stealer had copied itself, unsigned, into another
// product's folder in Program Files as explorer.exe (it ran elevated) and
// read eight apps' secrets in a second. Where a program sits vouches for
// nothing: the bait judge's "installed software" rule (classify's
// installed.go: an explorer.exe outside the Windows folder is posing) has
// nobody vouch for it, so frozen at the second app.
func TestM1UnsignedInInstalledFolderFrozenAtTheSecond(t *testing.T) {
	m1Run(t, `C:\Program Files (x86)\Mozilla Maintenance Service\explorer.exe`)
}
