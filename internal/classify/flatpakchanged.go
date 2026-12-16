package classify

import (
	"path"
	"strings"
)

// flatpakFileKey names one file across deployments. Keep the user, app ID,
// architecture, branch, and whole path within files/. Used only to explain a
// catch. Neither a path nor a deployment record can establish trust.
func flatpakFileKey(file, id string) string {
	const mark = "/.local/share/flatpak/"
	home, app, ok := strings.Cut(file, mark)
	if !ok || home == "" || !path.IsAbs(file) || path.Clean(file) != file {
		return ""
	}
	p := strings.SplitN(app, "/", 7)
	if len(p) != 7 || (p[0] != "app" && p[0] != "runtime") || p[1] != id || p[5] != "files" {
		return ""
	}
	p[4] = ""
	return home + mark + strings.Join(p, "/")
}

// flatpakChanged explains an update or edit only for a previously pinned
// file. Prefer a matching current pin over older versions still in Trusted.
func (c *Classifier) flatpakChanged(image string, pid uint32, mark FlatpakMark) bool {
	if mark.ID == "" || mark.By != "" || len(c.Ignore) == 0 {
		return false
	}
	file := image
	if mark.Via != "" {
		if c.ScriptOf == nil {
			return false
		}
		file = c.ScriptOf(pid, image)
	}
	key := flatpakFileKey(file, mark.ID)
	if key == "" {
		return false
	}
	var sum string
	changed := false
	for _, r := range c.Ignore {
		old, pin := r.Path, r.SHA256
		if mark.Via != "" {
			old, pin = r.Script, r.ScriptSHA256
		}
		if pin == "" || flatpakFileKey(old, mark.ID) != key {
			continue
		}
		if old == file {
			if sum == "" {
				if c.Hash == nil {
					return false
				}
				sum = c.Hash(file)
			}
			if sum == "" || strings.EqualFold(sum, pin) {
				return false
			}
		}
		changed = true
	}
	return changed
}

// UserFlatpakBackupFiles checks that the sandbox operand names the script
// that was inspected, and that its launcher belongs to the same deployment.
// A path cannot establish trust. Both files still need their own hashes.
func UserFlatpakBackupFiles(id, operand, script, starter string) bool {
	const mark = "/.local/share/flatpak/app/"
	if id == "" || !strings.HasPrefix(operand, "/app/") || path.Clean(operand) != operand ||
		flatpakFileKey(script, id) == "" || flatpakFileKey(starter, id) == "" || script == starter {
		return false
	}
	_, app, ok := strings.Cut(script, mark)
	if !ok || strings.Count(script, mark) != 1 {
		return false
	}
	parts := strings.SplitN(app, "/", 6)
	if len(parts) != 6 || parts[0] != id || parts[4] != "files" || parts[5] != strings.TrimPrefix(operand, "/app/") {
		return false
	}
	return strings.HasPrefix(starter, strings.TrimSuffix(script, parts[5]))
}
