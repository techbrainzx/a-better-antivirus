package update

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// The release keys the updater trusts, in order: PublicKey, then NextKeys.
func builtInKeys() []string { return append([]string{PublicKey}, NextKeys...) }

// install.sh checks a release against its own copies of the release keys,
// as PEM blocks. They must be the keys the updater trusts, or a release
// signed with a next key (or a rotation, docs/release-security.md) breaks
// every Linux install. install.ps1 carries them too (and runs its own
// ed25519 in installps1_windows_test.go).
func TestInstallScriptsHaveTheReleaseKeys(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// (Line endings as checked out: a Windows checkout may have CRLF.)
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	i := strings.Index(s, "RELEASE_KEYS='")
	if i < 0 {
		t.Fatal("install.sh has no RELEASE_KEYS")
	}
	rest := []byte(s[i+len("RELEASE_KEYS='"):])
	rest = rest[:strings.IndexByte(string(rest), '\'')]
	var got []string
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		k, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		pub, ok := k.(ed25519.PublicKey)
		if !ok {
			t.Fatalf("install.sh's release key is a %T, not ed25519", k)
		}
		got = append(got, base64.StdEncoding.EncodeToString(pub))
	}
	if !slices.Equal(got, builtInKeys()) {
		t.Fatalf("install.sh carries %v, the updater trusts %v", got, builtInKeys())
	}
	if !strings.Contains(s, "\nSITE=https://"+Host+"\n") {
		t.Error("install.sh doesn't get releases from the update site")
	}

	ps, err := os.ReadFile(filepath.Join("..", "..", "install.ps1"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "$releaseKeys = @('" + strings.Join(builtInKeys(), "', '") + "')"; !strings.Contains(string(ps), want) {
		t.Errorf("install.ps1 doesn't carry the updater's release keys: want %s", want)
	}
	if !strings.Contains(string(ps), "$site = 'https://"+Host+"'") {
		t.Error("install.ps1 doesn't get releases from the update site")
	}
	// Neither script asks GitHub for anything any more.
	for name, src := range map[string]string{"install.sh": s, "install.ps1": string(ps)} {
		for _, gh := range []string{"api.github.com", "github.com/", "githubusercontent"} {
			if strings.Contains(src, gh) {
				t.Errorf("%s still names %s", name, gh)
			}
		}
	}
}

// Where install.sh downloads from and which key it checks against come only
// from its own command line (--test-release), never from the environment,
// which any program running as the person can set (S06).
func TestInstallScriptTakesNoReleaseSourceFromTheEnvironment(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, v := range []string{"ABA_RELEASE_URL", "ABA_TAG", "ABA_RELEASE_KEY"} {
		if strings.Contains(s, "$"+v) || strings.Contains(s, "${"+v) {
			t.Errorf("install.sh reads %s", v)
		}
	}
	if !strings.Contains(s, "unset -f printf") || !strings.Contains(s, "curl -q") || !strings.Contains(s, `if [ "$key" = - ]; then key=$builtin; fi`) {
		t.Error("install.sh: exported functions, .curlrc, or the root side's own keys")
	}
	if !strings.Contains(s, `"${1:-}" = --test-release`) || !strings.Contains(s, "TEST MODE") {
		t.Error("install.sh has no --test-release, or doesn't say it's in test mode")
	}
	for _, f := range []string{"install.sh", "install.ps1"} {
		b, err := os.ReadFile(filepath.Join("..", "..", f))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), "Using ABA_ARGS from your environment") {
			t.Errorf("%s doesn't say when ABA_ARGS is used", f)
		}
		// Round 2: only setting up, never a weaker level, from the
		// environment; never back to an older release by surprise.
		if !strings.Contains(string(b), "ABA_ARGS may only hold install") || !strings.Contains(string(b), "older than") {
			t.Errorf("%s: no ABA_ARGS list or no downgrade check", f)
		}
	}
}

// S06 round 3: a trace prompt (PS4) and xtrace set in the environment make
// the shell run a command at every line. install.sh switches that off at
// its first lines and, started from a file, starts again with a clean
// environment: at most the line or two before that may run it. (Run only
// where the script stops at once, not being on Linux: on Linux it would go
// on to download.)
func TestInstallScriptStopsTheEnvironmentsCommands(t *testing.T) {
	if runtime.GOOS == "linux" || runtime.GOOS == "windows" {
		t.Skip("the script would carry on here")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(t.TempDir(), "ran")
	ps4 := "PS4=$(echo x >> " + marker + ")+ "
	count := func() int {
		b, _ := os.ReadFile(marker)
		os.Remove(marker)
		return strings.Count(string(b), "x")
	}
	for _, how := range []struct {
		name string
		cmd  *exec.Cmd
	}{
		{"from a file", exec.Command("/bin/sh", script)},
		{"piped in", exec.Command("/bin/sh", "-c", "/bin/sh < '"+script+"'")},
	} {
		how.cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=/usr/bin:/bin", "SHELLOPTS=xtrace", ps4}
		out, _ := how.cmd.CombinedOutput()
		if !strings.Contains(string(out), "This installer is for Linux") {
			t.Fatalf("%s: didn't run as expected: %s", how.name, out)
		}
		if n := count(); n > 3 {
			t.Errorf("%s: the environment's trace prompt ran %d times", how.name, n)
		}
	}
}

// The third re-check: install.sh's start again with a clean environment
// keeps every proxy setting (a SOCKS proxy too), and a "started again"
// mark set beforehand doesn't skip it.
func TestInstallScriptStartsAgainCleanKeepingProxies(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a shell script")
	}
	b, err := os.ReadFile(filepath.Join("..", "..", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	i, j := strings.Index(s, "set -eu\n"), strings.Index(s, "unset ABA_INSTALL_CLEAN\n")
	if i < 0 || j < i {
		t.Fatal("install.sh's start-again lines not found")
	}
	// Those lines alone, then what the environment holds.
	script := filepath.Join(t.TempDir(), "x-install.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\n"+s[i:j]+"unset ABA_INSTALL_CLEAN\n/usr/bin/env\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", script)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "FOO=planted", "ABA_INSTALL_CLEAN=1",
		"ALL_PROXY=socks5h://127.0.0.1:1080", "all_proxy=socks5h://127.0.0.1:1080", "NO_PROXY=localhost", "HTTP_PROXY=http://p:3128", "https_proxy=http://p:3128"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	env := strings.Split(string(out), "\n")
	if slices.Contains(env, "FOO=planted") {
		t.Fatalf("a preset mark skipped starting again: %s", out)
	}
	for _, want := range []string{"ALL_PROXY=socks5h://127.0.0.1:1080", "all_proxy=socks5h://127.0.0.1:1080", "NO_PROXY=localhost", "HTTP_PROXY=http://p:3128", "https_proxy=http://p:3128"} {
		if !slices.Contains(env, want) {
			t.Errorf("%s dropped: %s", want, out)
		}
	}
}
