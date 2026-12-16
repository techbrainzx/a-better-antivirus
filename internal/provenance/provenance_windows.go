package provenance

// On Windows, who made a program is its Authenticode signature: embedded in
// the file, or (how most of Windows itself is signed) listed in a system
// catalog. Signer is the certificate's display name. A Store app's files
// have neither: their package vouches for them (package_windows.go).

import (
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	wintrust                                 = windows.NewLazySystemDLL("wintrust.dll")
	procWTHelperProvDataFromStateData        = wintrust.NewProc("WTHelperProvDataFromStateData")
	procWTHelperGetProvSignerFromChain       = wintrust.NewProc("WTHelperGetProvSignerFromChain")
	procWTHelperGetProvCertFromChain         = wintrust.NewProc("WTHelperGetProvCertFromChain")
	procCryptCATAdminAcquireContext2         = wintrust.NewProc("CryptCATAdminAcquireContext2")
	procCryptCATAdminReleaseContext          = wintrust.NewProc("CryptCATAdminReleaseContext")
	procCryptCATAdminCalcHashFromFileHandle2 = wintrust.NewProc("CryptCATAdminCalcHashFromFileHandle2")
	procCryptCATAdminEnumCatalogFromHash     = wintrust.NewProc("CryptCATAdminEnumCatalogFromHash")
	procCryptCATCatalogInfoFromContext       = wintrust.NewProc("CryptCATCatalogInfoFromContext")
	procCryptCATAdminReleaseCatalogContext   = wintrust.NewProc("CryptCATAdminReleaseCatalogContext")
)

const (
	trustENoSignature        = 0x800B0100
	trustESubjectFormUnknown = 0x800B0003
	trustEProviderUnknown    = 0x800B0001
	certNameSimpleDisplay    = 4
)

type cryptProviderCert struct {
	Size uint32
	Cert *windows.CertContext
}

type catalogInfo struct {
	Size        uint32
	CatalogFile [windows.MAX_PATH]uint16
}

type wintrustCatalogInfo struct {
	Size                 uint32
	CatalogVersion       uint32
	CatalogFilePath      *uint16
	MemberTag            *uint16
	MemberFilePath       *uint16
	MemberFile           windows.Handle
	CalculatedFileHash   *byte
	CalculatedFileHashSz uint32
	CatalogContext       uintptr
	CatAdmin             uintptr
}

type cacheEntry struct {
	res Result
	at  time.Time
}

var (
	cacheMu sync.Mutex
	cache   = map[string]cacheEntry{}
)

// cacheFor is how long a result is reused. Short on purpose: see fileKey.
const cacheFor = 2 * time.Minute

// fileKey identifies the file at path as it is right now: its path plus its
// identity on disk, size and modification time. A result cached under the
// path alone would let a signed file be verified, then swapped for another
// one at the same path that inherits the "signed" verdict. (Size and time can
// be forged by overwriting in place, which is why results also expire soon.)
func fileKey(path string) string {
	key := strings.ToLower(path)
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return key
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return key
	}
	defer windows.CloseHandle(h)
	var fi windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &fi) != nil {
		return key
	}
	return key + "|" + hex.EncodeToString([]byte{
		byte(fi.VolumeSerialNumber), byte(fi.VolumeSerialNumber >> 8), byte(fi.VolumeSerialNumber >> 16), byte(fi.VolumeSerialNumber >> 24),
		byte(fi.FileIndexLow), byte(fi.FileIndexLow >> 8), byte(fi.FileIndexLow >> 16), byte(fi.FileIndexLow >> 24),
		byte(fi.FileIndexHigh), byte(fi.FileIndexHigh >> 8), byte(fi.FileIndexHigh >> 16), byte(fi.FileIndexHigh >> 24),
		byte(fi.FileSizeLow), byte(fi.FileSizeLow >> 8), byte(fi.FileSizeLow >> 16), byte(fi.FileSizeLow >> 24), byte(fi.FileSizeHigh),
		byte(fi.LastWriteTime.LowDateTime), byte(fi.LastWriteTime.LowDateTime >> 8), byte(fi.LastWriteTime.LowDateTime >> 16), byte(fi.LastWriteTime.LowDateTime >> 24),
		byte(fi.LastWriteTime.HighDateTime), byte(fi.LastWriteTime.HighDateTime >> 8), byte(fi.LastWriteTime.HighDateTime >> 16), byte(fi.LastWriteTime.HighDateTime >> 24),
	})
}

// Verify checks path, trying the embedded signature first and then the system
// catalogs. Results are cached briefly per file (see fileKey).
func Verify(path string) Result {
	key := fileKey(path)
	cacheMu.Lock()
	for k, e := range cache {
		if time.Since(e.at) > cacheFor {
			delete(cache, k)
		}
	}
	if e, ok := cache[key]; ok {
		cacheMu.Unlock()
		return withRevocation(e.res, path)
	}
	cacheMu.Unlock()

	res := verifyEmbedded(path)
	if !res.Signed {
		if pr, ok := verifyPackage(path); ok {
			res = pr
		} else if cr, ok := verifyCatalog(path); ok {
			res = cr
		}
	}
	cacheMu.Lock()
	cache[key] = cacheEntry{res, time.Now()}
	cacheMu.Unlock()
	return withRevocation(res, path)
}

// MaxCatalog: a bigger file isn't looked up in the system catalogs by
// VerifyHandle. Finding it there means hashing all of it, and the files
// Windows signs through its catalogs (its own components) are far smaller:
// a program padded to gigabytes would otherwise cost seconds.
const MaxCatalog = 128 << 20

// VerifyHandle checks the file open as h (path is only its name, for
// Windows' records): the embedded signature, then the system catalogs
// (for a file of at most MaxCatalog bytes, size), read through h alone, so
// what's checked is that very file whatever its name leads to now. Not
// cached. (A file with no signature of its own in a Store app's folder is
// the exception: its package is asked about, by the path, which only
// Windows' installer can write to. See package_windows.go.)
func VerifyHandle(path string, h windows.Handle, size int64) Result {
	res := withRevocation(verifyEmbeddedHandle(path, h), path)
	if !res.Signed {
		// (A Store app's: its package vouches for it. See package.go.)
		if pr, ok := verifyPackage(path); ok {
			return pr
		}
	}
	if !res.Signed && size <= MaxCatalog {
		if _, err := windows.Seek(h, 0, 0); err == nil {
			if cr, ok := verifyCatalogHandle(path, h); ok {
				res = cr
			}
		}
	}
	return res
}

func verifyEmbedded(path string) Result { return verifyEmbeddedHandle(path, 0) }

func verifyEmbeddedHandle(path string, h windows.Handle) Result {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return Result{Error: err.Error()}
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p, File: h}
	return runWinTrust(windows.WTD_CHOICE_FILE, unsafe.Pointer(&fi), false)
}

func runWinTrust(choice uint32, info unsafe.Pointer, catalog bool) Result {
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE, // offline-safe; we may be isolated
		UnionChoice:                     choice,
		FileOrCatalogOrBlobOrSgnrOrCert: info,
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       windows.WTD_CACHE_ONLY_URL_RETRIEVAL | windows.WTD_REVOCATION_CHECK_NONE,
	}
	err := windows.WinVerifyTrustEx(windows.HWND(windows.InvalidHandle), &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	res := Result{Catalog: catalog}
	var code uint32
	if err != nil {
		var errno windows.Errno
		if errors.As(err, &errno) {
			code = uint32(errno)
		}
	}
	switch {
	case err == nil:
		res.Signed, res.Valid = true, true
	case code == trustENoSignature || code == trustESubjectFormUnknown || code == trustEProviderUnknown:
		res.Signed = false
	default:
		res.Signed = true
		res.Error = err.Error()
	}
	if res.Signed && data.StateData != 0 {
		var leaf *windows.CertContext
		res.Signer, leaf = signerName(data.StateData)
		res.Publisher = publisherOf(leaf)
		if res.Valid && !catalog && leaf != nil {
			// (Windows' own catalogs are never asked about: see revoke.go.)
			res.revKey = certKey(leaf)
		}
	}
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.HWND(windows.InvalidHandle), &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return res
}

// signerName is the signing certificate's display name, and the
// certificate (OS-owned memory: only good until the state is closed).
func signerName(state windows.Handle) (string, *windows.CertContext) {
	prov, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(state))
	if prov == 0 {
		return "", nil
	}
	sgnr, _, _ := procWTHelperGetProvSignerFromChain.Call(prov, 0, 0, 0)
	if sgnr == 0 {
		return "", nil
	}
	pc, _, _ := procWTHelperGetProvCertFromChain.Call(sgnr, 0)
	if pc == 0 {
		return "", nil
	}
	cert := (*(**cryptProviderCert)(unsafe.Pointer(&pc))).Cert // OS-owned memory
	if cert == nil {
		return "", nil
	}
	buf := make([]uint16, 256)
	n := windows.CertGetNameString(cert, certNameSimpleDisplay, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return "", cert
	}
	return windows.UTF16ToString(buf[:n]), cert
}

// verifyCatalog looks the file's hash up in the system catalogs (how most
// in-box Windows binaries are signed). ok=false if no catalog contains it.
func verifyCatalog(path string) (Result, bool) {
	f, err := windows.Open(path, windows.O_RDONLY, 0)
	if err != nil {
		return Result{}, false
	}
	defer windows.CloseHandle(f)
	return verifyCatalogHandle(path, f)
}

func verifyCatalogHandle(path string, f windows.Handle) (Result, bool) {
	p, _ := windows.UTF16PtrFromString(path)

	for _, alg := range []string{"SHA256", "SHA1"} {
		algp, _ := windows.UTF16PtrFromString(alg)
		var admin uintptr
		if r, _, _ := procCryptCATAdminAcquireContext2.Call(uintptr(unsafe.Pointer(&admin)), 0, uintptr(unsafe.Pointer(algp)), 0, 0); r == 0 {
			continue
		}
		res, ok := func() (Result, bool) {
			defer procCryptCATAdminReleaseContext.Call(admin, 0)
			var size uint32 = 64
			hash := make([]byte, size)
			if r, _, _ := procCryptCATAdminCalcHashFromFileHandle2.Call(admin, uintptr(f), uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&hash[0])), 0); r == 0 {
				return Result{}, false
			}
			hash = hash[:size]
			catCtx, _, _ := procCryptCATAdminEnumCatalogFromHash.Call(admin, uintptr(unsafe.Pointer(&hash[0])), uintptr(size), 0, 0)
			if catCtx == 0 {
				return Result{}, false
			}
			defer procCryptCATAdminReleaseCatalogContext.Call(admin, catCtx, 0)
			ci := catalogInfo{Size: uint32(unsafe.Sizeof(catalogInfo{}))}
			if r, _, _ := procCryptCATCatalogInfoFromContext.Call(catCtx, uintptr(unsafe.Pointer(&ci)), 0); r == 0 {
				return Result{}, false
			}
			tag, _ := windows.UTF16PtrFromString(strings.ToUpper(hex.EncodeToString(hash)))
			wci := wintrustCatalogInfo{
				Size:                 uint32(unsafe.Sizeof(wintrustCatalogInfo{})),
				CatalogFilePath:      &ci.CatalogFile[0],
				MemberTag:            tag,
				MemberFilePath:       p,
				MemberFile:           f,
				CalculatedFileHash:   &hash[0],
				CalculatedFileHashSz: size,
				CatAdmin:             admin,
			}
			r := runWinTrust(windows.WTD_CHOICE_CATALOG, unsafe.Pointer(&wci), true)
			return r, r.Signed
		}()
		if ok {
			return res, true
		}
	}
	return Result{}, false
}

// publisherOf is the certificate's subject and issuer organization, in
// Result.Publisher's form ("" not readable).
func publisherOf(c *windows.CertContext) string {
	if c == nil || c.EncodedCert == nil || c.Length == 0 {
		return ""
	}
	cert, err := x509.ParseCertificate(append([]byte(nil), unsafe.Slice(c.EncodedCert, c.Length)...))
	if err != nil {
		return ""
	}
	first := func(v []string) string {
		if len(v) == 0 {
			return ""
		}
		return v[0]
	}
	s := cert.Subject
	return "O=" + first(s.Organization) + ";L=" + first(s.Locality) + ";ST=" + first(s.Province) + ";C=" + first(s.Country) +
		";IssuerO=" + first(cert.Issuer.Organization)
}
