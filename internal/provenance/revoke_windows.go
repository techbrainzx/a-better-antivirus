package provenance

// The signature cancellation check on Windows (see revoke.go): Windows'
// own revocation checking (WinVerifyTrust with the whole chain's
// revocation status, which Windows fetches from the certificate issuer's
// own revocation lists and responders, named in the certificates, and
// caches), asked about one signing certificate at a time, in the
// background.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	certERevoked              = 0x800B010C // CERT_E_REVOKED
	cryptERevoked             = 0x80092010 // CRYPT_E_REVOKED
	wtdRevocationCheckChainEx = 0x00000080 // WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
)

// certKey is the signing certificate's fingerprint: every file it signed
// shares the answer.
func certKey(c *windows.CertContext) string {
	if c == nil || c.EncodedCert == nil || c.Length == 0 {
		return ""
	}
	sum := sha256.Sum256(unsafe.Slice(c.EncodedCert, c.Length))
	return "cert:" + hex.EncodeToString(sum[:])
}

// withRevocation: r as it stands once its certificate's cancellation is
// taken into account (and asked about, if it hasn't been lately).
func withRevocation(r Result, path string) Result {
	if r.Valid && r.revKey != "" && revoked(r.revKey, path, r.Signer) {
		return markRevoked(r)
	}
	return r
}

// Current is r, a result made earlier and kept (the service keeps one per
// file, for as long as the file stays as it is), as it stands now: a
// signature its issuer cancelled since counts as cancelled, and one nobody
// asked about lately is asked about again.
func Current(r Result, path string) Result { return withRevocation(r, path) }

func init() {
	osRevocationCheck = revocationCheckWindows
	rev.changed = func() {
		cacheMu.Lock()
		cache = map[string]cacheEntry{}
		cacheMu.Unlock()
	}
}

// revocationCheckWindows asks Windows whether the signature on the file at
// path still stands, the issuer's revocation status included (online).
func revocationCheckWindows(path string) (revAnswer, string) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return revUnknown, err.Error()
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
		ProvFlags:                       wtdRevocationCheckChainEx,
	}
	err = windows.WinVerifyTrustEx(windows.HWND(windows.InvalidHandle), &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	windows.WinVerifyTrustEx(windows.HWND(windows.InvalidHandle), &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return revocationAnswer(err)
}

// revocationAnswer reads WinVerifyTrust's answer: only "revoked" says
// cancelled; anything else that isn't a pass (offline, no answer from the
// issuer, the file gone) is "couldn't ask".
func revocationAnswer(err error) (revAnswer, string) {
	if err == nil {
		return revGood, ""
	}
	var errno windows.Errno
	if errors.As(err, &errno) {
		switch uint32(errno) {
		case certERevoked, cryptERevoked:
			return revRevoked, ""
		}
	}
	return revUnknown, err.Error()
}
