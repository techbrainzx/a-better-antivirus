package notify

import (
	"embed"
	"io/fs"
)

// The toast's pictures (ToastArt), drawn by installer/art/src/toast.mjs.
//
//go:embed art/*.png
var artFS embed.FS

// ToastPictures are the toast's pictures by file name, for the install to
// put next to aba.exe (install.registerToast).
func ToastPictures() map[string][]byte {
	out := map[string][]byte{}
	names, _ := fs.Glob(artFS, "art/*.png")
	for _, n := range names {
		if b, err := artFS.ReadFile(n); err == nil {
			out[n[len("art/"):]] = b
		}
	}
	return out
}
