package engine

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
)

// typedToolReasons names the tool, not the shell, in the reason of a
// command typed at a terminal that was done before ABA heard of it. On a Mac
// cat has exited by the time the open is seen, so the read is put down to
// the zsh it ran in (detect.Access.Opener names cat) and the reason reads
// "zsh was run from a terminal (zsh on /dev/ttys001)". The alert's name
// already says cat (alerts.ShownName); this makes its reason agree:
// "cat was run from a terminal (zsh on /dev/ttys001): …". The verdict's
// own slice is never changed (it may be the classifier's).
func typedToolReasons(v classify.Verdict, image, opener string) []string {
	if !v.Typed || opener == "" || len(v.Reasons) == 0 {
		return v.Reasons
	}
	shell, tool := filepath.Base(image), filepath.Base(opener)
	if shell == tool || shell == "." || tool == "." {
		return v.Reasons
	}
	prefix := shell + " was run from a terminal ("
	out := make([]string, len(v.Reasons))
	for i, r := range v.Reasons {
		if strings.HasPrefix(r, prefix) {
			r = tool + r[len(shell):]
		}
		out[i] = r
	}
	return out
}
