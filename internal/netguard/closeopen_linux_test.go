package netguard

import (
	"os"
	"testing"
)

// canCut: root, with the kernel's firewall (a privileged container will do).
func canCut(t *testing.T) {
	if os.Geteuid() != 0 {
		fail(t, "needs root")
	}
	if err := Available(); err != nil {
		fail(t, "no nftables here: %v", err)
	}
}

// needsService: root is all the cut needs on Linux.
func needsService(error) string { return "" }
