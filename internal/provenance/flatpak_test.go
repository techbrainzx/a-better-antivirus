package provenance

import (
	"bytes"
	"strings"
	"testing"
)

func TestFlatpakCommitRequiresSignatureRefAndBytes(t *testing.T) {
	const id = "org.gnome.World.PikaBackup"
	commit, hash := strings.Repeat("a", 64), strings.Repeat("b", 64)
	const ref = "app/" + id + "/x86_64/stable"
	p := "/home/sam/.local/share/flatpak/" + ref + "/" + commit + "/files/bin/borg"
	o, ok := flatpakObjectOf(id, p)
	if !ok || o.ref != ref || o.commit != commit || o.file != "/files/bin/borg" {
		t.Fatalf("bad object: %+v", o)
	}
	for _, bad := range []string{"/app/bin/borg", strings.Replace(p, id, "org.fake", 1), strings.Replace(p, "/app/", "/runtime/", 1), strings.Replace(p, commit, "active", 1), p + "/../x", p + "\n", p + "/"} {
		if _, ok := flatpakObjectOf(id, bad); ok {
			t.Fatalf("accepted %q", bad)
		}
	}
	const good = "[GNUPG:] GOODSIG 1 test\n[GNUPG:] VALIDSIG 1\n"
	for _, status := range []string{"", "Good signature", "[GNUPG:] GOODSIG 1 test", good + "[GNUPG:] REVKEYSIG 1", good + "[GNUPG:] KEYEXPIRED 1", good + good} {
		if validFlatpakSignature(status) {
			t.Fatalf("bad verifier status %q", status)
		}
	}
	signedRef, sig, status, fileSum := "'"+ref+"'\n", "[[byte 0xfa, 0x1e]]\n", good, hash
	matches := func() bool {
		return flatpakMatches(o, hash, func(key string) string {
			if key == "--print-metadata-key=xa.ref" {
				return signedRef
			}
			return sig
		}, func(s []byte) bool { return bytes.Equal(s, []byte{0xfa, 0x1e}) && validFlatpakSignature(status) }, func(file string) string {
			if file != o.file {
				t.Fatal(file)
			}
			return fileSum
		})
	}
	if !matches() {
		t.Fatal("missing good evidence")
	}
	for _, c := range []struct {
		field *string
		bad   string
	}{
		{&signedRef, "'app/other/x86_64/stable'"}, {&sig, "[[byte 0xFF]]"}, {&sig, "[[]]"}, {&sig, "[[byte 0xFA], [0x1e]]"},
		{&status, ""}, {&fileSum, strings.Repeat("c", 64)}, {&fileSum, ""},
	} {
		old := *c.field
		*c.field = c.bad
		if matches() {
			t.Fatalf("accepted %q", c.bad)
		}
		*c.field = old
	}
}
