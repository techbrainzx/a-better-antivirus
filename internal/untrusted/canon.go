package untrusted

import "github.com/vulnix0x4/a-better-antivirus/internal/paths"

// Canonical is where the file or folder at p really is (paths.Canonical).
func Canonical(p string) string { return paths.Canonical(p) }
