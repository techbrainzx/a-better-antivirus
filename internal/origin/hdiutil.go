package origin

import "strings"

// Imager is a Looker that can also say which disk image file a volume
// mounted on this Mac came from (the engine's on macOS: `hdiutil info`).
// The image file keeps the download stamp; what's inside the volume has
// none of its own.
type Imager interface {
	// ImageOf is the disk image file mounted at mount ("" when not known).
	ImageOf(mount string) string
}

// ImageFromHdiutil reads `hdiutil info`'s text: one block per mounted
// image, split by a line of "="; "image-path : <file>" names the image, and
// a line of the block ends with a tab and the mount point.
func ImageFromHdiutil(out, mount string) string {
	if mount == "" {
		return ""
	}
	for _, block := range strings.Split(out, "\n=") {
		img, here := "", false
		for _, ln := range strings.Split(block, "\n") {
			ln = strings.TrimRight(ln, "\r")
			if k, v, ok := strings.Cut(ln, ":"); ok && strings.TrimSpace(k) == "image-path" {
				img = strings.TrimSpace(v)
			}
			if i := strings.LastIndexByte(ln, '\t'); i >= 0 && ln[i+1:] == mount {
				here = true
			}
		}
		if here && strings.HasPrefix(img, "/") {
			return img
		}
	}
	return ""
}
