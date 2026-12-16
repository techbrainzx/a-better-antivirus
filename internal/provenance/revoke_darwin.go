package provenance

// The signature cancellation check on macOS (see revoke.go): Gatekeeper's
// own assessment (spctl), which asks Apple whether the developer's
// certificate was revoked and whether the notarisation ticket still
// stands, asked about one program file at a time, in the background.
// Apple's own code is never asked about.

import (
	"context"
	"os/exec"
	"strings"
)

// withRevocation: r (the file at path, as it is: key) as it stands once
// its signature's cancellation is taken into account.
func withRevocation(r Result, path, key string) Result {
	if !r.Valid || r.Signer == AppleSigner {
		return r
	}
	if revoked("file:"+path+"|"+key, path, r.Signer) {
		return markRevoked(r)
	}
	return r
}

func init() {
	osRevocationCheck = revocationCheckDarwin
	rev.changed = func() {
		cacheMu.Lock()
		cache = map[string]cached{}
		cacheMu.Unlock()
	}
}

// assessTarget is what Gatekeeper assesses for a program file: the app
// bundle it's inside of, if it's one's main program or helper.
func assessTarget(path string) string {
	if i := strings.Index(path, ".app/Contents/"); i >= 0 {
		return path[:i+len(".app")]
	}
	return path
}

func revocationCheckDarwin(path string) (revAnswer, string) {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/spctl", "--assess", "--type", "execute", "-vv", assessTarget(path)).CombinedOutput()
	return spctlAnswer(string(out), err, ctx.Err() != nil)
}

// spctlAnswer reads Gatekeeper's answer: only a revoked certificate or
// notarisation says cancelled. Accepted, or rejected for anything else
// (not notarised, say: what the plain check already weighed), is not
// cancelled; a failure or a timeout is "couldn't ask".
func spctlAnswer(out string, err error, timedOut bool) (revAnswer, string) {
	l := strings.ToLower(out)
	switch {
	case timedOut:
		return revUnknown, "Gatekeeper took too long"
	case strings.Contains(l, "revoked"):
		return revRevoked, ""
	case strings.Contains(l, "accepted"), strings.Contains(l, "rejected"):
		return revGood, ""
	case err != nil:
		return revUnknown, strings.TrimSpace(out)
	}
	return revUnknown, "no answer"
}

// Notarized reports whether Gatekeeper accepts the program file at path
// (the app bundle it's in, see assessTarget) as notarised Developer ID code
// ("source=Notarized Developer ID"). Not cached: asked only in the
// background, for a new start-up entry (the service's startup alert).
func Notarized(path string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/spctl", "--assess", "--type", "execute", "-vv", assessTarget(path)).CombinedOutput()
	return notarizedAnswer(string(out), err)
}

// notarizedAnswer reads spctl's answer for Notarized: accepted, from a
// notarised Developer ID (never revoked, never another source).
func notarizedAnswer(out string, err error) bool {
	l := strings.ToLower(out)
	return err == nil && strings.Contains(l, "accepted") && strings.Contains(l, "source=notarized developer id") && !strings.Contains(l, "revoked")
}
