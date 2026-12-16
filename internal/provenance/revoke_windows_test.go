package provenance

import (
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A result kept from before a cancellation (the service keeps one per file
// while the file stays as it is) counts as cancelled once the answer is in,
// without waiting for the service to restart.
func TestKeptResultTurnsCancelled(t *testing.T) {
	startFake(t, filepath.Join(t.TempDir(), "revoked-signatures.json"), func(string) (revAnswer, string) { return revRevoked, "" })
	kept := withKey(Result{Signed: true, Valid: true, Signer: "Some Vendor"}, "cert:cc")
	if !Current(kept, `C:\x\a.exe`).Valid {
		t.Fatal("cancelled before the system said so")
	}
	waitFor(t, "the answer", func() bool { return !Current(kept, `C:\x\a.exe`).Valid })
	if c := Current(kept, `C:\x\a.exe`); !c.Revoked || c.Error != RevokedError {
		t.Fatalf("%+v", c)
	}
}

func TestRevocationAnswers(t *testing.T) {
	for code, want := range map[uint32]revAnswer{
		0x800B010C: revRevoked, // CERT_E_REVOKED
		0x80092010: revRevoked, // CRYPT_E_REVOKED
		0x80092013: revUnknown, // CRYPT_E_REVOCATION_OFFLINE
		0x80092012: revUnknown, // CRYPT_E_NO_REVOCATION_CHECK
		0x800B0100: revUnknown, // TRUST_E_NOSIGNATURE (the file changed meanwhile)
	} {
		if got, _ := revocationAnswer(windows.Errno(code)); got != want {
			t.Errorf("%#x: %v, want %v", code, got, want)
		}
	}
	if got, _ := revocationAnswer(nil); got != revGood {
		t.Error("a pass")
	}
	// Windows' own catalog signatures are never asked about.
	if r := withRevocation(Result{Signed: true, Valid: true, Catalog: true, Signer: "Microsoft Windows"}, `C:\Windows\System32\cmd.exe`); !r.Valid {
		t.Error("catalog")
	}
}
