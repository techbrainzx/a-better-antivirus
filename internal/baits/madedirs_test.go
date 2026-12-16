package baits

import (
	"path/filepath"
	"reflect"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Blend hands the person only folders ABA made: the ones it recorded and
// those on the way from them to files it made, not others found inside.
func TestMadeDirs(t *testing.T) {
	root := filepath.Join(t.TempDir(), "AppData")
	top := filepath.Join(root, "Exodus")
	bs := &config.BaitState{
		CreatedDirs: []string{top},
		Files: []config.BaitFile{
			{Path: filepath.Join(top, "exodus.wallet", "seed.seco"), Created: true},
			{Path: filepath.Join(top, "exodus.wallet", "info.seco"), Created: true},
			{Path: filepath.Join(top, "adopted", "mine.txt"), Created: false},
			{Path: filepath.Join(root, "Other", "x.txt"), Created: true},
		},
	}
	want := []string{top, filepath.Join(top, "exodus.wallet")}
	if got := madeDirs(bs); !reflect.DeepEqual(got, want) {
		t.Errorf("madeDirs = %v, want %v", got, want)
	}
}
