//go:build linux || darwin

package origin

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// set writes a user attribute, or skips where the file system keeps none.
func set(t *testing.T, p, name string, v []byte) {
	t.Helper()
	if err := unix.Setxattr(p, name, v, 0); err != nil {
		if errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EPERM) {
			t.Skipf("no user attributes here: %v", err)
		}
		t.Fatal(err)
	}
}

// What the real tools write (Linux: curl --xattr, checked in Docker
// 2026-12-10; macOS: Safari and Chrome's quarantine attribute), read back
// from a real file, and the birth time.
func TestOfRealAttributes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "setup.bin")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if o := Of(p); o != nil {
		t.Fatalf("no attribute: %+v", o)
	}
	switch runtime.GOOS {
	case "linux":
		set(t, p, "user.xdg.origin.url", []byte("https://example.com/a/setup.bin"))
		set(t, p, "user.creator", []byte("curl"))
		o := Of(p)
		if o == nil || o.URL != "https://example.com/a/setup.bin" || o.Via != "curl" {
			t.Fatalf("%+v", o)
		}
		// a hostile value: cleaned, bounded
		set(t, p, "user.xdg.origin.url", []byte("https://evil.example/\x1b[2J‮gpj.exe"))
		if o := Of(p); o == nil || o.URL != "https://evil.example/[2Jgpj.exe" {
			t.Fatalf("%+v", o)
		}
	case "darwin":
		set(t, p, "com.apple.quarantine", []byte("0083;674f1a2b;Safari;4A1B2C3D-0000-0000-0000-000000000000"))
		o := Of(p)
		if o == nil || o.Via != "Safari" || o.When.Unix() != 0x674f1a2b || o.URL != "" {
			t.Fatalf("%+v", o)
		}
	}
	if b := Born(p); b.IsZero() {
		t.Log("no birth time on this file system")
	} else if time.Since(b) > time.Hour || time.Until(b) > time.Minute {
		t.Fatalf("born %v", b)
	}
}
