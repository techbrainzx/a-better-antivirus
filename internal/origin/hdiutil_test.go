package origin

import (
	"strings"
	"testing"
)

const hdiutilInfo = `framework       : 717.0.1
driver          : 703.40.1
================================================
image-path      : /Users/admin/Downloads/QuickPDF.dmg
image-alias     : /Users/admin/Downloads/QuickPDF.dmg
shadow-path     : <none>
icon-path       : /System/Library/PrivateFrameworks/DiskImages.framework/Resources/CDiskImage.icns
image-type      : read-only disk image
system-image    : false
blockcount      : 9768
writeable       : false
autodiskmount   : true
removable       : true
image-encrypted : false
mounting user   : admin
mounting mode   : <unknown>
process ID      : 5112
/dev/disk9	GUID_partition_scheme	
/dev/disk9s1	48465300-0000-11AA-AA11-00306543ECAC	/Volumes/QuickPDF
================================================
image-path      : /Users/Shared/tm.sparsebundle
image-alias     : /Users/Shared/tm.sparsebundle
/dev/disk8	GUID_partition_scheme	
/dev/disk8s1	41504653-0000-11AA-AA11-00306543ECAC	/Volumes/TMDisk
`

func TestImageFromHdiutil(t *testing.T) {
	for mount, want := range map[string]string{
		"/Volumes/QuickPDF":  "/Users/admin/Downloads/QuickPDF.dmg",
		"/Volumes/TMDisk":    "/Users/Shared/tm.sparsebundle",
		"/Volumes/Quick":     "", // (a prefix isn't the mount)
		"/Volumes/Elsewhere": "",
		"":                   "",
	} {
		if got := ImageFromHdiutil(hdiutilInfo, mount); got != want {
			t.Errorf("%q: %q, want %q", mount, got, want)
		}
	}
}

// imagerFS is fakeFS with disk images (mount -> image file).
type imagerFS struct {
	*fakeFS
	images map[string]string
}

func (l imagerFS) ImageOf(mount string) string { return l.images[mount] }

// A program run from a disk image Safari downloaded: the volume's image
// file has the stamp, and names the site (mac-night 2026-12-10: "ABA can't
// tell where the disk image came from" with QuickPDF.dmg's stamp right there).
func TestTraceDiskImageStamp(t *testing.T) {
	dmg := "/Users/admin/Downloads/QuickPDF.dmg"
	f := imagerFS{&fakeFS{marks: map[string]*Origin{dmg: {File: dmg, Via: "Safari", URL: "http://downloads.photoapps.test:8815/QuickPDF.dmg"}}},
		map[string]string{"/Volumes/QuickPDF": dmg}}
	a := Trace("/Volumes/QuickPDF/QuickPDF", nil, -1, nil, f)
	if a.From != "archive" || a.Link != LinkVolume || a.Archive != dmg || a.Mark == nil {
		t.Fatalf("%+v", a)
	}
	if got, want := Tell(a, "", "darwin").Sentence(nil), "Came out of QuickPDF.dmg, which was downloaded from downloads.photoapps.test."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	// no image known (or a looker that can't tell): the volume's name only
	a = Trace("/Volumes/QuickPDF/QuickPDF", nil, -1, nil, f.fakeFS)
	if a.Archive != "QuickPDF" || a.Mark != nil {
		t.Fatalf("%+v", a)
	}
	if got := Tell(a, "", "darwin").Sentence(nil); !strings.Contains(got, "can't tell where the disk image came from") {
		t.Errorf("got %q", got)
	}
}
