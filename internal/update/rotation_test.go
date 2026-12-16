package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"
)

// withKeys sets the trusted and revoked keys for one test.
func withKeys(t *testing.T, current string, next, revoked []string) {
	t.Helper()
	oldP, oldN, oldR := PublicKey, NextKeys, RevokedKeys
	PublicKey, NextKeys, RevokedKeys = current, next, revoked
	t.Cleanup(func() { PublicKey, NextKeys, RevokedKeys = oldP, oldN, oldR })
}

func newKey(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub), priv
}

func sign(priv ed25519.PrivateKey, msg []byte) []byte {
	return []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)) + "\n")
}

func TestNextKeyIsTrusted(t *testing.T) {
	cur, curPriv := newKey(t)
	next, nextPriv := newKey(t)
	withKeys(t, cur, []string{next}, nil)

	msg := []byte("abc  aba_v1.0.0_windows_amd64.exe\n")
	if err := VerifySignature(msg, sign(curPriv, msg)); err != nil {
		t.Fatalf("current key rejected: %v", err)
	}
	if err := VerifySignature(msg, sign(nextPriv, msg)); err != nil {
		t.Fatalf("next key rejected: %v", err)
	}
	_, stranger := newKey(t)
	if err := VerifySignature(msg, sign(stranger, msg)); err == nil {
		t.Fatal("a key that isn't listed was accepted")
	}
}

func TestRevokedKeyIsRefused(t *testing.T) {
	cur, curPriv := newKey(t)
	next, nextPriv := newKey(t)
	// The rotation release: the next key is now the current one, the old one
	// is revoked but (by mistake) still listed as a next key.
	withKeys(t, next, []string{cur}, []string{cur})

	msg := []byte("abc  aba_v2.0.0_windows_amd64.exe\n")
	if err := VerifySignature(msg, sign(curPriv, msg)); err == nil {
		t.Fatal("a revoked key was accepted")
	}
	if err := VerifySignature(msg, sign(nextPriv, msg)); err != nil {
		t.Fatalf("new current key rejected: %v", err)
	}
}

func TestTrustedKeysSkipsJunk(t *testing.T) {
	cur, _ := newKey(t)
	withKeys(t, cur, []string{"", "not base64!", base64.StdEncoding.EncodeToString([]byte("short")), cur}, nil)
	if got := len(TrustedKeys()); got != 1 {
		t.Fatalf("TrustedKeys() = %d keys, want 1 (junk and duplicates left out)", got)
	}
}

func TestEveryKeyRevokedRefusesAll(t *testing.T) {
	cur, curPriv := newKey(t)
	withKeys(t, cur, nil, []string{cur})
	msg := []byte("x")
	if err := VerifySignature(msg, sign(curPriv, msg)); err == nil {
		t.Fatal("accepted a signature with no trusted key left")
	}
}

// Every key built into ABA is a well-formed ed25519 key and none is revoked:
// a typo in a next key would silently leave ABA with nothing to rotate to.
func TestBuiltInKeysAreWellFormed(t *testing.T) {
	if got, want := len(TrustedKeys()), 1+len(NextKeys); got != want {
		t.Fatalf("TrustedKeys() = %d keys, want %d (PublicKey + NextKeys)", got, want)
	}
}
