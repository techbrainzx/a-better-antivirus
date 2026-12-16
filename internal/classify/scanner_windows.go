package classify

// ScannerToolFolder: Linux only (see scanner_linux.go); here the system's
// own folders hold no other maker's program (SystemBinary).
func ScannerToolFolder(image string) bool { return false }

// scannerLibraryWhy (Windows): the first code file of pid in a folder you
// can write to.
func (c *Classifier) scannerLibraryWhy(pid uint32, _, _ string) string { return c.codeFilesWhy(pid) }
