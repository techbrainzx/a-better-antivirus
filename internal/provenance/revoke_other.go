//go:build !windows && !darwin

package provenance

// Linux has no program signatures that a certificate's cancellation could
// take back: what vouches for a program there is the package that owns
// it, in folders only root can change (provenance_linux.go). Nothing to
// ask about.

func withRevocation(r Result, path string) Result { return r }
