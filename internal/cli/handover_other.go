//go:build !linux

package cli

// handOver: only Linux's packages put a second copy of the program on the
// PATH (handover_linux.go).
func handOver(version string) {}
