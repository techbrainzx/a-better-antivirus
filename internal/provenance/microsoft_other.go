//go:build !windows

package provenance

import "errors"

// VerifyMicrosoft: Windows only (see microsoft_windows.go).
func VerifyMicrosoft(path string) error {
	return errors.New("checking for Microsoft's signature is only done on Windows")
}
