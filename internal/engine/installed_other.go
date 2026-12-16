//go:build !windows

package engine

// registeredBy: only Windows keeps a list of installed programs ABA reads
// for this (macOS and Linux go by signatures and packages).
func registeredBy(dir string) string { return "" }
