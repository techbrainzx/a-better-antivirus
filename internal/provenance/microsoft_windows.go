package provenance

import (
	"errors"
	"fmt"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// VerifyMicrosoft checks that the program at path is code-signed by
// Microsoft: a signature Windows vouches for, by a certificate named
// "Microsoft Corporation" whose chain ends in one of Microsoft's own roots
// (Windows' CERT_CHAIN_POLICY_MICROSOFT_ROOT, the 2011 application root
// included), not just any root this PC trusts (which a person, and so any
// program running as them, can add to), and that isn't revoked. Revocation
// is looked up online; when that can't be done (offline), it isn't held
// against the program. ABA-Setup.exe runs this (`aba signed-by-microsoft`) on the
// WebView2 installer it downloads, before it runs it as administrator.
func VerifyMicrosoft(path string) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	fi := windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: p}
	data := windows.WinTrustData{
		Size:                            uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE, // (checked below, tolerating offline)
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&fi),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
	}
	verr := windows.WinVerifyTrustEx(windows.HWND(windows.InvalidHandle), &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	defer func() {
		data.StateAction = windows.WTD_STATEACTION_CLOSE
		windows.WinVerifyTrustEx(windows.HWND(windows.InvalidHandle), &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	}()
	if verr != nil {
		return fmt.Errorf("its signature doesn't hold: %w", verr)
	}
	leaf := signerCert(data.StateData)
	if leaf == nil {
		return errors.New("no signer certificate")
	}
	if name := certName(leaf); !strings.EqualFold(name, "Microsoft Corporation") {
		return fmt.Errorf("signed by %q, not Microsoft Corporation", name)
	}
	const (
		revocationExcludeRoot = 0x40000000 // CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
		appRootFlag           = 0x00020000 // MICROSOFT_ROOT_CERT_CHAIN_POLICY_CHECK_APPLICATION_ROOT_FLAG
	)
	para := windows.CertChainPara{URLRetrievalTimeout: 15000}
	para.Size = uint32(unsafe.Sizeof(para))
	var chain *windows.CertChainContext
	// The signature's own certificates (leaf.Store) supply the intermediates.
	if err := windows.CertGetCertificateChain(0, leaf, nil, leaf.Store, &para, revocationExcludeRoot, 0, &chain); err != nil {
		return fmt.Errorf("couldn't build its certificate chain: %w", err)
	}
	defer windows.CertFreeCertificateChain(chain)
	if chain.TrustStatus.ErrorStatus&windows.CERT_TRUST_IS_REVOKED != 0 {
		return errors.New("its certificate was revoked")
	}
	pp := windows.CertChainPolicyPara{Flags: appRootFlag}
	pp.Size = uint32(unsafe.Sizeof(pp))
	var st windows.CertChainPolicyStatus
	st.Size = uint32(unsafe.Sizeof(st))
	if err := windows.CertVerifyCertificateChainPolicy(windows.CERT_CHAIN_POLICY_MICROSOFT_ROOT, chain, &pp, &st); err != nil {
		return fmt.Errorf("couldn't check its root: %w", err)
	}
	if st.Error != 0 {
		return fmt.Errorf("its certificate chain doesn't end in a Microsoft root (0x%08x)", st.Error)
	}
	return nil
}

// signerCert is the signing certificate WinVerifyTrust found (OS-owned
// memory, valid until the state is closed).
func signerCert(state windows.Handle) *windows.CertContext {
	if state == 0 {
		return nil
	}
	prov, _, _ := procWTHelperProvDataFromStateData.Call(uintptr(state))
	if prov == 0 {
		return nil
	}
	sgnr, _, _ := procWTHelperGetProvSignerFromChain.Call(prov, 0, 0, 0)
	if sgnr == 0 {
		return nil
	}
	pc, _, _ := procWTHelperGetProvCertFromChain.Call(sgnr, 0)
	if pc == 0 {
		return nil
	}
	return (*(**cryptProviderCert)(unsafe.Pointer(&pc))).Cert
}

func certName(cert *windows.CertContext) string {
	buf := make([]uint16, 256)
	n := windows.CertGetNameString(cert, certNameSimpleDisplay, 0, nil, &buf[0], uint32(len(buf)))
	if n <= 1 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}
