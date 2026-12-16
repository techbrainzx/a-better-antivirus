//go:build !windows

package safefile

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"math"
	"os"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Look is Windows only for now (only Windows lists a caught host program's
// payload and add-ons).
func Look(path string, o Options) Facts { return Facts{Skip: SkipFailed} }

// Probe is Windows only for now.
func Probe(path string) (found bool, skip string) { return false, "" }

// ID is Windows only for now.
func ID(path string) (string, bool) { return "", false }

// Stat is Windows only for now.
func Stat(path string) (st Stamp, skip string) { return Stamp{}, SkipFailed }

// FinalPath is Windows only.
func FinalPath(path string) (string, error) { return "", errors.New("not on this system") }

// Attrs: see safefile_windows.go.
type Attrs struct {
	ID               string
	Size             int64
	Written, Created time.Time
}

// FileAttrs is Windows only for now.
func FileAttrs(path string) (Attrs, bool) { return Attrs{}, false }

// DirCreated is Windows only for now.
func DirCreated(path string) (time.Time, bool) { return time.Time{}, false }

// BaitID is Windows only for now.
func BaitID(path string) (string, bool) { return "", false }

// EmbeddedSignature is Windows only.
func EmbeddedSignature(path string) (signed bool, size int64, skip string) {
	return false, 0, SkipFailed
}

// Fingerprint is the SHA-256 of an ordinary file, read through one handle,
// within d, if it's at most max bytes; skip says why not.
func Fingerprint(path string, d time.Duration, max int64) (sum, skip string) {
	type res struct{ sum, skip string }
	r, skip := BoundedWhy(d, func() res {
		f, err := paths.OpenRegular(path)
		if err != nil {
			return res{"", SkipFailed}
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return res{"", SkipNotFile}
		} else if fi.Size() > max {
			return res{"", SkipBig}
		}
		h := sha256.New()
		limit := fi.Size()
		if limit < math.MaxInt64 {
			limit++
		}
		n, err := io.Copy(h, io.LimitReader(f, limit))
		if err != nil || n != fi.Size() {
			return res{"", SkipFailed}
		}
		after, err := os.Stat(path)
		if err != nil || !os.SameFile(fi, after) || after.Size() != n || !after.ModTime().Equal(fi.ModTime()) {
			return res{"", SkipFailed}
		}
		return res{hex.EncodeToString(h.Sum(nil)), ""}
	})
	if skip != "" {
		return "", skip
	}
	return r.sum, r.skip
}

// Signature checks path's signature by name here (no safefile yet), within d.
func Signature(path string, d time.Duration) provenance.Result {
	r, skip := BoundedWhy(d, func() provenance.Result { return provenance.Verify(path) })
	if skip != "" {
		return Unchecked(skip)
	}
	return r
}
