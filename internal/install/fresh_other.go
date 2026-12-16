//go:build !windows

package install

// freshDataDir: on macOS (/Library/Application Support) and Linux
// (/var/lib) the data folder's parent is writable by root only, so nothing
// without administrator rights can make it before ABA is installed.
func freshDataDir() (string, error) { return "", nil }
