//go:build !windows

package provenance

// ProductName is Windows' (version information): "" here.
func ProductName(path string) string { return "" }
