// Package baitstest puts the source tree's bait places (internal/baits'
// bait-places.txt) in use for the tests of a package that works with baits:
//
//	import _ "github.com/vulnix0x4/a-better-antivirus/internal/baits/baitstest"
//
// in one of its _test.go files. A program reads them from where ABA is
// installed (baits.LoadPlaces); a test binary has none there. Only tests
// import this package.
package baitstest

import (
	"path/filepath"
	"runtime"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

func init() {
	_, me, _, ok := runtime.Caller(0)
	if !ok {
		panic("baitstest: can't tell where the source is")
	}
	if err := baits.LoadPlacesFrom(filepath.Join(filepath.Dir(me), "..", baits.PlacesFileName)); err != nil {
		panic("baitstest: " + err.Error())
	}
}
