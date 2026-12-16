//go:build linux || darwin

package engine

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// The script behind a launcher on macOS and Linux (wl-paste --watch x.sh)
// is looked at by name once the alert is out: fingerprinted, never a bait.
func TestHostedByName(t *testing.T) {
	e, _ := kindEngine()
	dir := t.TempDir()
	script := filepath.Join(dir, "swap.sh")
	bait := filepath.Join(dir, "wallet.dat")
	os.WriteFile(script, []byte("#!/bin/sh\nwl-copy x\n"), 0o755)
	os.WriteFile(bait, []byte("bait"), 0o600)
	os.Symlink(bait, filepath.Join(dir, "link.sh"))
	e.index = map[string]string{paths.Key(bait): "wallet"}

	h := e.hostedByName(&alerts.Hosted{Kind: "script", Path: script, Unchecked: true})
	if h.Unchecked || h.SHA256 == "" || h.Signature == nil || h.Skip != "" || h.Missing || !h.File() {
		t.Fatalf("script not looked at: %+v", h)
	}
	if h := e.hostedByName(&alerts.Hosted{Kind: "script", Path: bait}); h.Bait != "wallet" || h.SHA256 != "" {
		t.Fatalf("bait: %+v", h)
	}
	if h := e.hostedByName(&alerts.Hosted{Kind: "script", Path: filepath.Join(dir, "link.sh")}); h.Bait != "wallet" || h.SHA256 != "" {
		t.Fatalf("bait through a link: %+v", h)
	}
	if h := e.hostedByName(&alerts.Hosted{Kind: "script", Path: filepath.Join(dir, "gone.sh")}); !h.Missing || h.File() {
		t.Fatalf("missing: %+v", h)
	}
	if h := e.hostedByName(&alerts.Hosted{Kind: "script", Path: dir}); h.Skip == "" || h.File() {
		t.Fatalf("a folder: %+v", h)
	}
}
