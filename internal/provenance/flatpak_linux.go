package provenance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// FlatpakCommit checks only the system's local, root-owned Flathub mirror.
// Never pass a user repository, user keyring or user filesystem path to
// either tool. Nothing is downloaded, imported or written to the repository.
func FlatpakCommit(id, file, observed string) string {
	const repo = "/var/lib/flatpak/repo"
	const keyring = repo + "/flathub.trustedkeys.gpg"
	const ostree = "/usr/bin/ostree"
	const gpgv = "/usr/bin/gpgv"

	o, ok := flatpakObjectOf(id, file)
	if !ok || len(observed) != 64 {
		return ""
	}
	obj := repo + "/objects/" + o.commit[:2] + "/" + o.commit[2:] + ".commit"
	for _, p := range []string{obj, obj + "meta", repo + "/config", keyring, ostree, gpgv} {
		st, err := os.Lstat(p)
		if err != nil || !st.Mode().IsRegular() {
			return ""
		}
		if real, err := filepath.EvalSymlinks(p); err != nil || real != p {
			return ""
		}
		if root, _ := RootOnly(p); !root {
			return ""
		}
	}
	f, err := os.Open(obj)
	if err != nil {
		return ""
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(f, 4<<20+1))
	f.Close()
	if err != nil || n > 4<<20 || hex.EncodeToString(sum.Sum(nil)) != o.commit {
		return ""
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	run := func(dst io.Writer, limit int64, stdin []byte, program string, args ...string) bool {
		cmd := exec.CommandContext(ctx, program, args...)
		cmd.Dir = "/"
		cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=/nonexistent"}
		cmd.Stdin = bytes.NewReader(stdin)
		out, err := cmd.StdoutPipe()
		if err != nil || cmd.Start() != nil {
			return false
		}
		n, err := io.Copy(dst, io.LimitReader(out, limit+1))
		if err != nil || n > limit {
			cancel()
		}
		return cmd.Wait() == nil && ctx.Err() == nil
	}
	show := func(key string) string {
		var b bytes.Buffer
		if !run(&b, 128<<10, nil, ostree, "--repo="+repo, "show", key, o.commit) {
			return ""
		}
		return b.String()
	}
	verify := func(sig []byte) bool {
		var status bytes.Buffer
		if !run(&status, 32<<10, sig, gpgv, "--keyring", keyring, "--status-fd", "1", "-", obj) {
			return false
		}
		return validFlatpakSignature(status.String())
	}
	hashFile := func(p string) string {
		h := sha256.New()
		if !run(h, 64<<20, nil, ostree, "--repo="+repo, "cat", o.commit, p) {
			return ""
		}
		return hex.EncodeToString(h.Sum(nil))
	}
	if flatpakMatches(o, observed, show, verify, hashFile) {
		return o.commit
	}
	return ""
}
