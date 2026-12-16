package install

import (
	"crypto/rand"
	"os"
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// WriteList puts b, one of ABA's lists, at dst: closed to everyone but the
// service and administrators before a byte goes in, then put in place in
// one step, so no copy anyone else can read is ever there, not even for a
// moment.
func WriteList(dst string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".new-" + rand.Text()
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := config.AdminOnly(tmp); err != nil {
		return fail(err)
	}
	if _, err := f.Write(b); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := CheckWritten(tmp, int64(len(b))); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	return config.AdminOnly(dst)
}

// listCopies are where installed copies of ABA's lists are: the bait places
// here; more lists can be added where they are built in.
var listCopies = []func() []string{
	func() []string { return append([]string{baits.PlacesFile()}, baits.PackagedPlaces()...) },
}

// LockLists closes every installed copy of ABA's lists to all but the
// service and administrators: an install, an update or a repair leaves them
// that way, and the service does it again as it starts, so an install from
// before they were closed gets them closed with its first start. It reports
// the copies it couldn't close.
func LockLists() []error {
	var errs []error
	for _, copies := range listCopies {
		for _, p := range copies() {
			if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if err := config.AdminOnly(p); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errs
}
