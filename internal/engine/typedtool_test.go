package engine

import (
	"reflect"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// desktop-round-7 (Mac VM): a typed `cat bait` was headlined "cat opened…"
// but its reason still said "zsh was run from a terminal (zsh on …)".
func TestTypedToolReasonsNameTheTool(t *testing.T) {
	reasons := []string{"zsh was run from a terminal (zsh on /dev/ttys001): fine if you typed that yourself, but a script can read your files the same way", "signed by Apple"}
	v := classify.Verdict{Typed: true, Reasons: reasons}
	got := typedToolReasons(v, "/bin/zsh", "/bin/cat")
	want := []string{"cat was run from a terminal (zsh on /dev/ttys001): fine if you typed that yourself, but a script can read your files the same way", "signed by Apple"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q", got)
	}
	if reasons[0][:3] != "zsh" {
		t.Fatal("the verdict's own reasons were changed")
	}
	// Not typed, no opener, or the reader opened it itself: unchanged.
	for _, c := range []struct {
		v             classify.Verdict
		image, opener string
	}{
		{classify.Verdict{Reasons: reasons}, "/bin/zsh", "/bin/cat"},
		{v, "/bin/zsh", ""},
		{v, "/bin/cat", "/bin/cat"},
	} {
		if got := typedToolReasons(c.v, c.image, c.opener); !reflect.DeepEqual(got, reasons) {
			t.Errorf("%v %s %s: changed to %q", c.v.Typed, c.image, c.opener, got)
		}
	}
}
