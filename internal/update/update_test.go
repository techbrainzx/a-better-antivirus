package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	cases := []struct {
		cur, tag string
		want     bool
	}{
		{"v0.1.0", "v0.2.0", true},
		{"v0.2.0", "v0.2.0", false},
		{"v0.2.0", "v0.1.9", false}, // never downgrade
		{"v0.9.0", "v0.10.0", true}, // numeric, not lexical
		{"v1.0.0", "v0.99.99", false},
		{"dev", "v9.9.9", false},        // dev builds never update
		{"ci-abc123", "v9.9.9", false},  // CI builds never update
		{"v0.1.0", "v0.2.0-rc1", false}, // pre-releases are ignored
		{"v0.1.0", "garbage", false},
	}
	for _, c := range cases {
		if got := Newer(c.cur, c.tag); got != c.want {
			t.Errorf("Newer(%q, %q) = %v, want %v", c.cur, c.tag, got, c.want)
		}
	}
}

func TestLookup(t *testing.T) {
	sums := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF  aba_v1.0.0_windows_amd64.exe\n" +
		"fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  aba_v1.0.0_windows_arm64.exe\n"
	entries, err := parseSums([]byte(sums))
	if err != nil {
		t.Fatal(err)
	}
	if h := entries["aba_v1.0.0_windows_amd64.exe"]; h != strings.ToLower("0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF") {
		t.Fatalf("lookup = %q", h)
	}
	for _, name := range []string{"aba_v1.0.0_windows_386.exe", "windows_amd64.exe"} {
		if _, ok := entries[name]; ok {
			t.Fatalf("unexpected match for %q", name)
		}
	}
}

func TestVerifySignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	old := PublicKey
	PublicKey = base64.StdEncoding.EncodeToString(pub)
	defer func() { PublicKey = old }()

	msg := []byte("abc  aba_v1.0.0_windows_amd64.exe\n")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, msg)) + "\n"
	if err := VerifySignature(msg, []byte(sig)); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
	tampered := append([]byte(nil), msg...)
	tampered[0] = 'x'
	if err := VerifySignature(tampered, []byte(sig)); err == nil {
		t.Fatal("tampered checksum list accepted")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifySignature(msg, []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(other, msg)))); err == nil {
		t.Fatal("signature from another key accepted")
	}
	if err := VerifySignature(msg, []byte("not base64!")); err == nil {
		t.Fatal("garbage signature accepted")
	}
}

func TestBuiltInKeyIsValid(t *testing.T) {
	b, err := base64.StdEncoding.DecodeString(PublicKey)
	if err != nil || len(b) != ed25519.PublicKeySize {
		t.Fatalf("built-in release key is not a valid ed25519 public key")
	}
}
