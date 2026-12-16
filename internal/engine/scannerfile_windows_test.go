package engine

import "testing"

// fileID: macOS only (code mappings); not used on Windows.
func fileID(t *testing.T, p string) (uint32, uint64) { return 0, 0 }
