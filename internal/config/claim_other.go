//go:build !windows

package config

// claimDataDir: only Windows' data folder is in a folder where anyone may
// make one (see claim_windows.go).
func claimDataDir(string) error { return nil }

// ClaimDataDir: nothing to do (see claimDataDir).
func ClaimDataDir() error { return nil }
