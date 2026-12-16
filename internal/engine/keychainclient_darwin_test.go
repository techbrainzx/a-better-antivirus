package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// keychainRead is pid (image) reading the person's real login keychain.
func keychainRead(t *testing.T, pid uint32, image string) *detect.Access {
	t.Helper()
	for _, st := range baits.RealStores(realUser(), nil) {
		if st.ID == "keychain" {
			return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image,
				Path: filepath.Join(st.Root, "login.keychain-db"), Real: &detect.RealStore{ID: st.ID, Name: st.Name, Kind: st.Kind}}
		}
	}
	t.Fatal("no real login keychain store")
	return nil
}

// appleProgram is one of Apple's programs in the system (skipped where
// this macOS doesn't have it).
func appleProgram(t *testing.T, p string) string {
	t.Helper()
	if _, err := os.Stat(p); err != nil {
		t.Skipf("no %s on this Mac", p)
	}
	return p
}

func TestApplesOwnServiceReadingTheLoginKeychainRaisesNothing(t *testing.T) {
	for _, level := range []string{config.RealDataStandard, config.RealDataEvery} {
		e, ops, _ := realLevel(t, level)
		img := appleProgram(t, "/usr/libexec/searchpartyuseragent")
		const pid = 424501
		ops.images[pid] = img
		ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
		e.HandleRealRead(keychainRead(t, pid, img))
		e.HandleRealRead(keychainRead(t, pid+1, img)) // (and again, by another start of it)
		if len(ops.alerts()) != 0 || ops.frozen(pid) {
			t.Fatalf("%s: alerts %s, frozen %v", level, alertWords(ops.alerts()), ops.frozen(pid))
		}
	}
}

// What stays judged: the keychain tool itself (it reads what it's told
// to), a tool like cat, and a program nobody signed.
func TestTheLoginKeychainReadByAToolOrAnUnsignedProgramIsStillJudged(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	for i, p := range []string{"/usr/bin/security", "/bin/cat"} {
		img := appleProgram(t, p)
		pid := uint32(424510 + i)
		ops.images[pid] = img
		ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
		before := len(ops.alerts())
		e.HandleRealRead(keychainRead(t, pid, img))
		if len(ops.alerts()) == before && !ops.frozen(pid) {
			t.Fatalf("%s read the login keychain and nothing was said", p)
		}
	}

	dir := t.TempDir()
	unsigned := filepath.Join(dir, "searchpartyuseragent") // (an Apple program's name, not its code)
	if err := os.WriteFile(unsigned, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	const pid = 424520
	ops.images[pid] = unsigned
	e.HandleRealRead(keychainRead(t, pid, unsigned))
	if !ops.frozen(pid) {
		t.Fatalf("an unsigned program named like Apple's read the login keychain and wasn't frozen: %s", alertWords(ops.alerts()))
	}
}
