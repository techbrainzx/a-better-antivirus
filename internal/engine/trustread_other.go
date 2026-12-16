//go:build !darwin

package engine

import "github.com/vulnix0x4/a-better-antivirus/internal/detect"

// trustRead is macOS's (trustread_darwin.go): nothing here.
func (e *Engine) trustRead(oa *detect.Access, image string) bool { return false }
