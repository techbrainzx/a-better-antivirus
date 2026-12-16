package cli

// `aba install` after a newer .deb or .rpm went in over a set-up ABA.
//
// The package puts its program at /usr/bin/aba; once ABA is set up, the
// `aba` an administrator's PATH finds first is ABA's own copy
// (/usr/local/bin and /usr/local/sbin link to the program folder: sudo's
// PATH lists them before /usr/bin). So `sudo aba install` after
// `apt install ./newer.deb` or `dnf install ./newer.rpm` ran the older,
// installed copy, set that one up again, and said all was done (Linux night
// 2026-12-10, Ubuntu 24.04 and Fedora 45). The installed copy now hands
// `install` over to the package's copy when that one is newer. Never to an
// older one: `aba update` may have put a newer release in place than the
// package the computer still has.

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/update"
)

// packagedCLI is where the .deb and .rpm put the program.
var packagedCLI = "/usr/bin/aba"

// versionLine: what `aba --version` prints ("A Better Antivirus v0.14.84").
var versionLine = regexp.MustCompile(`\bv\d+\.\d+\.\d+(?:-beta\.\d+)?\b`)

// packagedVersion asks the program at p for its version ("" if it can't say).
var packagedVersion = func(p string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, p, "--version").Output()
	if err != nil {
		return ""
	}
	return versionLine.FindString(string(out))
}

// rootsAlone: fi belongs to root and no one else can change it (a variable
// for tests, which don't run as root).
var rootsAlone = func(fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && fi.Mode().Perm()&0o022 == 0
}

// handoverTo is the package's program to run `install` with instead of
// self ("" for none): self is ABA's installed copy (in installDir), and the
// package's program is root's alone and a newer release than version.
func handoverTo(self, installDir, pkg, version string) string {
	if r, err := filepath.EvalSymlinks(self); err == nil {
		self = r
	}
	if filepath.Dir(self) != filepath.Clean(installDir) {
		return "" // the package's own copy, or a download: it's the one meant
	}
	fi, err := os.Lstat(pkg)
	if err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	if !rootsAlone(fi) {
		return "" // only a program no one but root could have put there
	}
	if v := packagedVersion(pkg); v == "" || !update.Newer(version, v) {
		return ""
	}
	return pkg
}

// handOver runs `install` with the package's newer program, if there is
// one; it returns only if there isn't (or it couldn't be started).
func handOver(version string) {
	self, err := os.Executable()
	if err != nil {
		return
	}
	pkg := handoverTo(self, paths.InstallDir(), packagedCLI, version)
	if pkg == "" {
		return
	}
	fmt.Println("The package put a newer A Better Antivirus in " + filepath.Dir(pkg) + ": setting that one up.")
	syscall.Exec(pkg, append([]string{pkg}, os.Args[1:]...), os.Environ())
}
