package install

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestBundleFiles(t *testing.T) {
	p := InfoPlist("v1.2.3")
	for _, want := range []string{"<string>com.fileaccessmonitor.aba</string>", "<string>aba-app</string>", "<string>1.2.3</string>", "<string>14.0</string>", "<string>aba</string>"} {
		if !strings.Contains(p, want) {
			t.Errorf("Info.plist lacks %s", want)
		}
	}
	if b := InfoPlist("v1.2.3-beta.4"); !strings.Contains(b, "<string>1.2.3</string>") || strings.Contains(b, "beta") {
		t.Error("a beta's bundle version should be its release's numbers")
	}
	if !strings.Contains(InfoPlist("ci-xyz"), "<string>0.0.0</string>") {
		t.Error("a dev build's version isn't 0.0.0")
	}
	// icns: "icns", the file's length, then entries (type, length, PNG)
	ic := Icns()
	if !bytes.HasPrefix(ic, []byte("icns")) || int(binary.BigEndian.Uint32(ic[4:])) != len(ic) {
		t.Fatalf("odd icns header % x", ic[:16])
	}
	seen := map[string]bool{}
	for i := 8; i < len(ic); {
		if i+16 > len(ic) {
			t.Fatalf("icns entry at %d runs past the end", i)
		}
		n := int(binary.BigEndian.Uint32(ic[i+4:]))
		if n < 16 || i+n > len(ic) {
			t.Fatalf("icns entry %q at %d has odd length %d", ic[i:i+4], i, n)
		}
		if !bytes.Equal(ic[i+8:i+16], []byte("\x89PNG\r\n\x1a\n")) {
			t.Errorf("icns entry %q isn't a PNG", ic[i:i+4])
		}
		seen[string(ic[i:i+4])] = true
		i += n
	}
	for _, want := range []string{"icp4", "ic08", "ic10"} { // 16, 256 and 1024 px
		if !seen[want] {
			t.Errorf("icns lacks %s", want)
		}
	}
}
