//go:build !linux

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// PathShadowPins: on Linux only (start_linux.go).
func PathShadowPins(uint32) []config.PathPin { return nil }
