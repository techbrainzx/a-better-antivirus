package provenance

// A Store app's file is vouched for by its package (see package.go), when
// Windows says that package is installed at that very folder and came
// from the Store or with Windows itself. A file with the same names
// anywhere else, or a sideloaded package, is judged by its own signature
// (none, for a Store app's files): unsigned.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Both come from kernelbase.dll: kernel32.dll doesn't export
// GetStagedPackageOrigin (Windows 10 and 11 alike), and without it every
// Store app's file was taken as unsigned.
var (
	kernelbase                         = windows.NewLazySystemDLL("kernelbase.dll")
	procGetStagedPackagePathByFullName = kernelbase.NewProc("GetStagedPackagePathByFullName")
	procGetStagedPackageOrigin         = kernelbase.NewProc("GetStagedPackageOrigin")
)

type pkgEntry struct {
	signer string // "" when the package doesn't vouch for its files
	at     time.Time
}

var (
	pkgMu    sync.Mutex
	pkgCache = map[string]pkgEntry{}
)

// pkgCacheFor: what's found about a package is kept that long (per
// package and folder: a full name names one version of one package from
// one publisher, and its folder only TrustedInstaller can change).
const pkgCacheFor = 10 * time.Minute

// verifyPackage is the package's word for the file at path, if it's in a
// Store app's folder: ok false otherwise.
func verifyPackage(path string) (Result, bool) {
	root, full, ok := packageRoot(path)
	if !ok {
		return Result{}, false
	}
	key := strings.ToLower(root)
	pkgMu.Lock()
	for k, e := range pkgCache {
		if time.Since(e.at) > pkgCacheFor {
			delete(pkgCache, k)
		}
	}
	e, hit := pkgCache[key]
	pkgMu.Unlock()
	if !hit {
		e = pkgEntry{signer: packageSignerOf(root, full), at: time.Now()}
		pkgMu.Lock()
		if len(pkgCache) < 1024 {
			pkgCache[key] = e
		}
		pkgMu.Unlock()
	}
	if e.signer == "" {
		return Result{}, false
	}
	return Result{Signed: true, Valid: true, Signer: e.signer, Package: full}, true
}

// packageSignerOf asks Windows about the package full, said to be
// installed at root: who it's from, or "" if Windows doesn't have it
// there, or it wasn't installed from the Store or with Windows.
func packageSignerOf(root, full string) string {
	if procGetStagedPackagePathByFullName.Find() != nil || procGetStagedPackageOrigin.Find() != nil {
		return ""
	}
	fp, err := windows.UTF16PtrFromString(full)
	if err != nil {
		return ""
	}
	staged := stagedPath(fp)
	if staged == "" || !samePath(staged, root) {
		return ""
	}
	var origin uint32
	if r, _, _ := procGetStagedPackageOrigin.Call(uintptr(unsafe.Pointer(fp)), uintptr(unsafe.Pointer(&origin))); r != 0 || !originVouches(origin) {
		return ""
	}
	b, err := readSmall(filepath.Join(staged, "AppxManifest.xml"), maxManifest)
	if err != nil {
		return ""
	}
	m, ok := parseManifest(b)
	if !ok {
		return ""
	}
	return packageSigner(full, m)
}

// stagedPath is where Windows installed the package (staged for the whole
// computer, whoever it's registered for), or "".
func stagedPath(fp *uint16) string {
	n := uint32(windows.MAX_PATH)
	for range 2 {
		buf := make([]uint16, n)
		r, _, _ := procGetStagedPackagePathByFullName.Call(uintptr(unsafe.Pointer(fp)), uintptr(unsafe.Pointer(&n)), uintptr(unsafe.Pointer(&buf[0])))
		switch windows.Errno(r) {
		case 0:
			return windows.UTF16ToString(buf)
		case windows.ERROR_INSUFFICIENT_BUFFER:
			if n == 0 || n > 32768 {
				return ""
			}
			continue
		}
		return ""
	}
	return ""
}

func samePath(a, b string) bool {
	norm := func(p string) string {
		p = strings.TrimPrefix(strings.ReplaceAll(p, "/", `\`), `\\?\`)
		return strings.ToLower(filepath.Clean(p))
	}
	return norm(a) == norm(b)
}

// readSmall reads the plain file at p, if it's at most max bytes.
func readSmall(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > max {
		return nil, os.ErrInvalid
	}
	b := make([]byte, st.Size())
	n, err := f.ReadAt(b, 0)
	if int64(n) != st.Size() {
		return nil, err
	}
	return b, nil
}
