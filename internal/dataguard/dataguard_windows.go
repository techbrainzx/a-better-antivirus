package dataguard

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/appsec"
)

func heal() (Folder, error) {
	r, err := appsec.RepairDataDir()
	return Folder{Checked: r.Checked, Opened: r.Opened, Foreign: r.Foreign, Removed: r.Removed}, err
}

func touched(f Folder, p string) bool {
	return appsec.DataRepairReport{Opened: f.Opened, Foreign: f.Foreign, Removed: f.Removed}.Touched(p)
}

func check() error { return appsec.DataDirOpen() }
