//go:build !windows

package safefile

import (
	"crypto/sha256"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFingerprintBoundsAndOrdinaryFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "file")
	b := []byte("sample")
	if err := os.WriteFile(p, b, 0600); err != nil {
		t.Fatal(err)
	}
	for _, limit := range []int64{int64(len(b)), math.MaxInt64} {
		if sum, skip := Fingerprint(p, time.Second, limit); sum != fmt.Sprintf("%x", sha256.Sum256(b)) || skip != "" {
			t.Fatalf("limit %d got %s %s", limit, sum, skip)
		}
	}
	if sum, skip := Fingerprint(p, time.Second, 3); sum != "" || skip != SkipBig {
		t.Fatalf("oversize %s %s", sum, skip)
	}
	if sum, skip := Fingerprint(dir, time.Second, 1024); sum != "" || skip == "" {
		t.Fatalf("folder %s %s", sum, skip)
	}
}
