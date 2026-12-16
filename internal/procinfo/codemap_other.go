//go:build !darwin

package procinfo

import "errors"

// CodeMappings: macOS only (codemap_darwin.go); Linux and Windows judge a
// process's code their own way (classify's scanner_*.go).
func CodeMappings(pid uint32) ([]Mapped, error) { return nil, errors.ErrUnsupported }
