package classify

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Where a remembered backup copies to, as the system says it is.
//
// The command's words name the place (D:\Backup, /Volumes/Backup,
// nas:backup), but the same words can mean another drive given the same
// letter, a share mounted where the disk was, or another computer behind
// the same ssh name. So a backup rule also pins the place as the system
// names it (config.IgnoreRule.Dest): the volume's own identity, the share,
// or the address and port its ssh connected to. A run whose place isn't
// that one isn't covered by the rule: it's judged like any other reader of
// baits, with a line saying what changed (BackupMiss). Where ABA can't
// tell (no connection seen for an ssh place), the rule doesn't cover it
// either.
//
// The service finds the place (Classifier.DestNow): it never runs ssh or
// reads ssh's settings; the address comes from the run's own connection.

// DestHost is the computer an ssh place names (place as BackupPlace gives
// it): ssh://[user@]host[:port]/path, sftp:[user@]host:/path (restic),
// [user@]host:path (rsync, scp, borg). ok false: a path on this computer,
// or a place that isn't reached over ssh (s3:, rclone's remotes, a URL).
func DestHost(place string) (host string, ok bool) {
	p := strings.TrimSpace(place)
	low := strings.ToLower(p)
	switch {
	case p == "":
		return "", false
	case strings.HasPrefix(low, "ssh://"), strings.HasPrefix(low, "sftp://"):
		rest := p[strings.Index(p, "://")+3:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i]
		}
		return hostOnly(rest), hostOnly(rest) != ""
	case strings.HasPrefix(low, "sftp:"):
		rest := p[len("sftp:"):]
		return hostOnly(rest), hostOnly(rest) != ""
	case strings.Contains(p, "://"):
		return "", false
	}
	i := strings.IndexByte(p, ':')
	if i <= 0 || strings.ContainsAny(p[:i], `/\`) {
		return "", false // (a path, or a Windows path with its drive)
	}
	head := p[:i]
	if i == 1 && isLetter(p[0]) {
		return "", false // (C:\…, C:x)
	}
	if strings.HasPrefix(head, "[") && strings.HasSuffix(head, "]") {
		return head, true // ([fd00::5]:/backup)
	}
	if strings.Contains(head, "[") {
		// ([fd00::5]:/backup, jake@[fd00::5]:/backup: the colon found was
		// inside the brackets)
		if j := strings.IndexByte(p, ']'); j > 0 {
			return hostOnly(p[:j+1]), true
		}
		return "", false
	}
	switch strings.ToLower(head) {
	case "s3", "b2", "gs", "azure", "swift", "rest", "rclone", "file", "local":
		return "", false // (restic's other backends, rclone's)
	}
	return hostOnly(head), hostOnly(head) != ""
}

// hostOnly is the host of [user@]host[:port].
func hostOnly(s string) string {
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if j := strings.IndexByte(s, ']'); j > 0 {
			return s[:j+1]
		}
		return ""
	}
	if i := strings.IndexByte(s, ':'); i >= 0 {
		s = s[:i]
	}
	return s
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// BackupDestination separates operands from evidence. A drive, host alias
// or backend in the command only tells the service which observation to
// attempt. None of those strings is an identity by itself.
func BackupDestination(cmd string) (kind, place string) {
	w := copyWords(splitCommand(cmd))
	if len(w) < 2 {
		return "", ""
	}
	tool := strings.TrimSuffix(strings.ToLower(lastName(w[0])), ".exe")
	if !CopyTool(lastName(w[0])) && !CopyTool(tool) {
		return "", ""
	}
	// These options move the destination away from its usual operand.
	// Do not mistake the last source for the destination.
	for _, arg := range w[1:] {
		if strings.HasPrefix(arg, "--target-directory") || tool == "cp" && strings.HasPrefix(arg, "-t") {
			return "", ""
		}
	}
	place = backupPlace(cmd, false)
	switch {
	case strings.HasPrefix(place, `\\`) || strings.HasPrefix(place, "//"):
		return config.DestShare, place
	case strings.HasPrefix(place, "/") || len(place) >= 3 && isLetter(place[0]) && place[1] == ':' && (place[2] == '\\' || place[2] == '/'):
		return config.DestVolume, place
	}
	if tool != "rclone" {
		if _, ok := DestHost(place); ok {
			return config.DestSSH, place
		}
	}
	if SettingsTool(tool) || strings.Contains(place, "://") || strings.Contains(place, ":") {
		return config.DestNetwork, place
	}
	return "", ""
}

// A service with support for destination checking also refuses to silently
// enroll an older rule on an unobserved drive, mount or SSH server.
func (c *Classifier) destMiss(r config.IgnoreRule, pid uint32) *BackupDiff {
	if r.Dest == nil && (c.DestNow == nil || !BackupRuleTool(r)) {
		return nil
	}
	// An ordinary manual rule with no command or starter isn't an
	// approval of one particular backup.
	if r.Dest == nil && r.CommandLine == "" && r.Starter == "" {
		return nil
	}
	unseen := &BackupDiff{Kind: "destUnseen"}
	if r.Dest == nil || !r.Dest.Valid() || c.DestNow == nil || pid == 0 {
		return unseen
	}
	cmd := c.commandOf(pid)
	if cmd == "" {
		return unseen
	}
	// A run that had ended is never looked up by its PID: only where that
	// same run was sending, verified while it ran (ExitedDest), counts.
	look := c.DestNow
	if pid == c.Exited {
		if c.ExitedDest == nil {
			return unseen
		}
		look = func(_ uint32, cmd string) (config.BackupDest, bool) { return c.ExitedDest(cmd) }
	}
	now, ok := look(pid, cmd)
	if !ok || !now.Valid() {
		return unseen
	}
	if r.Dest.Same(now) {
		return nil
	}
	return &BackupDiff{Kind: "place", Was: r.Dest.ID, Now: now.ID}
}

// SharedTransport identifies explicit tunnelling or connection sharing.
// Implicit settings are never read, so an absent owning socket still fails.
func SharedTransport(cmd string) bool {
	for _, s := range []string{"controlmaster", "controlpath", "controlpersist", "proxycommand", "proxyjump", " -j ", " -s ", "ssh -m ", "ssh -w "} {
		if strings.Contains(strings.ToLower(cmd), s) {
			return true
		}
	}
	return false
}
