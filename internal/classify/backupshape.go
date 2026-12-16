package classify

import (
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// A backup's command changes a little every run.
//
// Pika Backup's borg names each archive anew (repo::2390b6-114fbcc6, then
// repo::2390b6-8f8f0bf3); a home-made backup writes docs-2026-12-10.tgz,
// a robocopy into D:\Backup\2026-12-10, rsync --link-dest=…/2026-12-09,
// restic --tag 20261210. "It's mine" remembered "only this exact command",
// so the very next run was caught again. A remembered copy tool's command
// now matches when it has the same shape (SameBackupCommand):
//
//   - the same words in the same places: the tool, every option, every
//     source folder, the destination's folder or host;
//   - where they differ, only the last name of a path (an archive or a
//     dated folder), the archive after borg's "::", or a value on its own
//     (--tag 20261210), and only by dates, times, counters or random tags
//     (runs of digits, or of hex letters and digits).
//
// So a new or changed option (rsync -e, tar --to-command, zip -TT), a new
// source folder, a destination in another folder, on another drive or
// another computer (a share, user@host:, s3://), or a borg or restic
// repository elsewhere, is not the backup you said was yours.

// SameBackupCommand reports whether now has the shape of was (see above).
// keep are folders that must stay exactly as they were wherever was names
// them (the source folders the backup was remembered over, where baits
// were: Documents2023 is not Documents2024).
func SameBackupCommand(was, now string, keep []string) bool {
	return CommandDiff(was, now, keep) == nil
}

// BackupDiff is how a run differs from the backup you said was yours, for
// the alert to say in plain words (Words in English; the app and the
// notification in your language, by Kind).
type BackupDiff struct {
	// Kind: option (a new option, What), optionGone (an option it no
	// longer has, What), place (it copies to Now instead of Was),
	// placeAny (to a different place, ABA can't name them), source (it
	// copies Now instead of Was), sourceAlso (it now also copies Now),
	// sourceGone (it no longer copies What), tool (it runs Now instead of
	// Was), started (its script was started another way), unknownWay (ABA
	// couldn't tell its script, What, was started the same way), unseen
	// (the tool, What, had finished before ABA saw its command, and ABA
	// couldn't tell its script was started the same way), script (the
	// script, What, has changed), connected (it connected to What),
	// command (anything else).
	Kind string `json:"kind"`
	What string `json:"what,omitempty"`
	Was  string `json:"was,omitempty"`
	Now  string `json:"now,omitempty"`
}

// Words is the alert's reason for d, in English.
func (d *BackupDiff) Words() string {
	const not = "This is not the backup you said was yours: "
	const yours = " was started the same way as the backup you said was yours"
	switch d.Kind {
	case "pathShadow":
		return d.What + " in " + d.Now + " was added or changed since you said this was yours (a version manager switching versions changes it too: if that was you, say It's mine again)"
	case "option":
		return not + "the command has a new option (" + d.What + ")"
	case "optionGone":
		return not + "the command no longer has the option " + d.What
	case "place":
		return not + "it now copies to a different place (" + d.Now + " instead of " + d.Was + ")"
	case "placeAny":
		return not + "it now copies to a different place"
	case "source":
		return not + "it now copies " + d.Now + " instead of " + d.Was
	case "sourceAlso":
		return not + "it now also copies " + d.Now
	case "sourceGone":
		return not + "it no longer copies " + d.What
	case "tool":
		return not + "it now runs " + d.Now + " instead of " + d.Was
	case "started":
		return not + "it is started a different way"
	case "unknownWay":
		return "ABA couldn't tell " + d.What + yours
	case "unseen":
		return d.What + " had finished before ABA could see its command, and ABA couldn't tell it" + yours
	case "script":
		return d.What + " has changed since you said this backup was yours, so ABA treats it as a new script"
	case "destUnseen":
		return "ABA couldn't verify where this backup was sending your files."
	case "connected":
		return "Your backup connected to " + d.What + " this time. It didn't when you said it was yours."
	case "scriptEdited":
		return d.What + " has changed since you said it was yours, so ABA treats it as a new script"
	case "scriptUnread":
		return "ABA couldn't read " + d.What + " this time to check it is the script you said was yours, so ABA treats it as a new script"
	}
	return not + "its command is different"
}

// CommandDiff is how now differs from was beyond a run's own names (see
// SameBackupCommand): nil when it has the same shape.
func CommandDiff(was, now string, keep []string) *BackupDiff {
	if SameCommandLine(was, now) {
		return nil
	}
	a, b := copyWords(splitCommand(was)), copyWords(splitCommand(now))
	if len(a) == 0 || len(b) == 0 {
		return &BackupDiff{Kind: "command"}
	}
	if !eq(a[0], b[0]) {
		return &BackupDiff{Kind: "tool", Was: lastName(a[0]), Now: lastName(b[0])}
	}
	win := winOptions(a[0])
	// Options first: a new one may do anything (rsync -e, tar
	// --to-command, zip -TT).
	oa, ob := optionNames(a[1:], win), optionNames(b[1:], win)
	for _, o := range ob {
		if !hasWord(oa, o) {
			return &BackupDiff{Kind: "option", What: o}
		}
	}
	for _, o := range oa {
		if !hasWord(ob, o) {
			return &BackupDiff{Kind: "optionGone", What: o}
		}
	}
	placeWas, placeNow := BackupPlace(was), BackupPlace(now)
	if len(a) != len(b) {
		pa, pb := positional(a[1:], win), positional(b[1:], win)
		for _, x := range pb {
			if !hasShape(pa, x, keep) {
				if placeWas != "" && !eq(placeWas, placeNow) {
					return placeDiff(placeWas, placeNow)
				}
				return &BackupDiff{Kind: "sourceAlso", Now: x}
			}
		}
		for _, x := range pa {
			if !hasShape(pb, x, keep) {
				return &BackupDiff{Kind: "sourceGone", What: x}
			}
		}
		return &BackupDiff{Kind: "command"}
	}
	for i := 1; i < len(a); i++ {
		if eq(a[i], b[i]) {
			continue
		}
		if !isKept(a[i], keep) && sameWord(a[i], b[i], false) {
			continue
		}
		switch {
		case isOption(a[i], win) || isOption(b[i], win):
			return &BackupDiff{Kind: "option", What: b[i]}
		case placeWas != "" && !eq(placeWas, placeNow):
			return placeDiff(placeWas, placeNow)
		case !strings.ContainsAny(a[i]+b[i], `/\:`) && isOption(a[i-1], win):
			// (an option's value: --tag 20261210 to --tag nightly)
			return &BackupDiff{Kind: "option", What: a[i-1] + " " + b[i]}
		default:
			return &BackupDiff{Kind: "source", Was: a[i], Now: b[i]}
		}
	}
	return nil
}

func placeDiff(was, now string) *BackupDiff {
	if was == "" || now == "" {
		return &BackupDiff{Kind: "placeAny"}
	}
	return &BackupDiff{Kind: "place", Was: was, Now: now}
}

func winOptions(tool string) bool {
	t := strings.TrimSuffix(strings.ToLower(lastName(tool)), ".exe")
	return t == "robocopy" || t == "xcopy"
}

// isOption: an option word (-x, --name, --name=value; robocopy's /E).
func isOption(s string, win bool) bool {
	return strings.HasPrefix(s, "-") || win && strings.HasPrefix(s, "/") && !strings.ContainsAny(s[1:], `/\`)
}

// optionNames are the options among words, each by its name (--tag=x:
// --tag; robocopy's /R:0: /R).
func optionNames(words []string, win bool) []string {
	var out []string
	for _, w := range words {
		if !isOption(w, win) {
			continue
		}
		if i := strings.IndexAny(w, "=:"); i > 1 {
			w = w[:i]
		}
		out = append(out, w)
	}
	return out
}

func positional(words []string, win bool) []string {
	var out []string
	for _, w := range words {
		if !isOption(w, win) {
			out = append(out, w)
		}
	}
	return out
}

func hasWord(xs []string, x string) bool {
	for _, y := range xs {
		if eq(x, y) {
			return true
		}
	}
	return false
}

// hasShape: one of xs is x, or x with the run's own names in it.
func hasShape(xs []string, x string, keep []string) bool {
	for _, y := range xs {
		if eq(x, y) || !isKept(y, keep) && sameWord(y, x, false) {
			return true
		}
	}
	return false
}

func isKept(x string, keep []string) bool {
	for _, k := range keep {
		if eq(strings.TrimRight(x, `/\`), strings.TrimRight(k, `/\`)) {
			return true
		}
	}
	return false
}

func sameWord(a, b string, tool bool) bool {
	if eq(a, b) {
		return true
	}
	if tool {
		return false // (another program)
	}
	// --link-dest=…/2026-12-09, --tag=20261210: the same option, its value
	// judged alone.
	if ia, ib := strings.Index(a, "="), strings.Index(b, "="); ia > 0 && ib > 0 && strings.HasPrefix(a, "-") {
		return eq(a[:ia], b[:ib]) && sameWord(a[ia+1:], b[ib+1:], false)
	}
	if strings.HasPrefix(a, "-") || strings.HasPrefix(b, "-") {
		return false // (another option: what it does may be anything)
	}
	// borg: repo::archive. The same repository; the archive's name is the
	// run's own.
	if ia, ib := strings.Index(a, "::"), strings.Index(b, "::"); ia >= 0 || ib >= 0 {
		return ia >= 0 && ib >= 0 && eq(a[:ia], b[:ib])
	}
	// A path: the same folder (on the same drive or computer), its last
	// name differing only by the run's date, time or tag.
	da, na := splitLast(a)
	db, nb := splitLast(b)
	if da != "" || db != "" {
		return eq(da, db) && runName(na, nb)
	}
	return runName(a, b)
}

// runName: two names that differ only by dates, times, counters or random
// tags (docs-2026-12-10.tgz and docs-2026-12-11.tgz; 2390b6-114fbcc6 and
// 2390b6-8f8f0bf3), and do differ there.
func runName(a, b string) bool {
	na, nb := varying(a), varying(b)
	return na == nb && strings.Contains(na, "#")
}

// varying is s with each run of digits, or of hex letters and digits with
// a digit in it, as "#".
func varying(s string) string {
	var out strings.Builder
	i := 0
	for i < len(s) {
		j := i
		digit := false
		for j < len(s) && isHex(s[j]) {
			digit = digit || s[j] >= '0' && s[j] <= '9'
			j++
		}
		if j > i && digit {
			out.WriteByte('#')
			i = j
			continue
		}
		if j > i {
			out.WriteString(strings.ToLower(s[i:j]))
			i = j
			continue
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// splitLast splits a path into its folder (with the drive, share or host:
// "" when it isn't a path) and its last name.
func splitLast(p string) (dir, name string) {
	p = strings.TrimRight(p, `/\`)
	i := strings.LastIndexAny(p, `/\`)
	if i < 0 {
		// host:path (rsync, scp) with no folder: the host is the place.
		if j := strings.Index(p, ":"); j > 1 {
			return p[:j+1], p[j+1:]
		}
		return "", p
	}
	return p[:i+1], p[i+1:]
}

func eq(a, b string) bool {
	if paths.FoldsCase() {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// splitCommand splits a command line into its words the way the program
// itself gets them (internal/cmdline): a Windows line by Windows' rules
// (an unquoted program path with blanks, "C:\Users\jake\Documents\" read
// as robocopy reads it), a macOS or Linux one as procinfo quoted it. A
// Windows line is told by its shape too (a drive or share first), so a
// rule made on Windows reads the same anywhere.
func splitCommand(s string) []string {
	s = strings.TrimSpace(s)
	if runtime.GOOS == "windows" || windowsLine(s) {
		return cmdline.Windows(s)
	}
	return cmdline.Unix(s)
}

// windowsLine: s starts with a Windows path (C:\…, "C:\…", \\server\…).
func windowsLine(s string) bool {
	s = strings.TrimPrefix(s, `"`)
	if len(s) >= 3 && s[1] == ':' && s[2] == '\\' && (s[0]|32 >= 'a' && s[0]|32 <= 'z') {
		return true
	}
	return strings.HasPrefix(s, `\\`)
}

// BackupPlace is where a backup's command writes to, in plain words for
// the card: the destination folder, the archive's folder, a borg or restic
// repository, a remote (host:path, s3://…); "" when ABA can't tell. A
// last name that's the run's own (a dated folder, an archive) is left out.
func BackupPlace(cmd string) string { return backupPlace(cmd, true) }
func backupPlace(cmd string, display bool) string {
	w := copyWords(splitCommand(cmd))
	if len(w) < 2 {
		return ""
	}
	tool := strings.TrimSuffix(strings.ToLower(lastName(w[0])), ".exe")
	winOpt := tool == "robocopy" || tool == "xcopy"
	option := func(s string) bool {
		if strings.HasPrefix(s, "-") {
			return true
		}
		if winOpt && strings.HasPrefix(s, "/") && !strings.ContainsAny(s[1:], `/\`) {
			return true
		}
		return false
	}
	var pos []string
	for _, x := range w[1:] {
		if !option(x) {
			pos = append(pos, x)
		}
	}
	archivePlace := func(file string) string {
		if !display {
			return file
		}
		return folderOf(file)
	}
	place := ""
	switch tool {
	case "borg":
		for _, x := range w[1:] {
			if i := strings.Index(x, "::"); i >= 0 {
				return x[:i]
			}
		}
	case "tar", "bsdtar", "gtar":
		// The archive: --file=X, -f X, or a cluster ending in f (czf X,
		// -czf X).
		for i := 1; i < len(w); i++ {
			x := w[i]
			if strings.HasPrefix(x, "--file=") {
				return archivePlace(x[len("--file="):])
			}
			cluster := strings.TrimPrefix(x, "-")
			if (x == "--file" || !strings.HasPrefix(x, "--") && (i == 1 || strings.HasPrefix(x, "-")) && letters(cluster) && strings.HasSuffix(cluster, "f")) && i+1 < len(w) {
				return archivePlace(w[i+1])
			}
		}
		return ""
	case "zip":
		if len(pos) > 0 {
			return archivePlace(pos[0])
		}
		return ""
	case "restic":
		for i, x := range w[1:] {
			switch {
			case strings.HasPrefix(x, "--repo="):
				return x[len("--repo="):]
			case (x == "-r" || x == "--repo") && i+2 < len(w):
				return w[i+2]
			}
		}
		return ""
	case "robocopy", "xcopy":
		if len(pos) > 1 {
			place = pos[1]
		}
	default:
		if len(pos) > 1 {
			place = pos[len(pos)-1]
		}
	}
	if place == "" {
		return ""
	}
	if !display && (place == "/" || len(place) == 3 && place[1] == ':' && (place[2] == '/' || place[2] == '\\')) {
		return place
	}
	if d, n := splitLast(place); display && d != "" && strings.Contains(varying(n), "#") {
		return strings.TrimRight(d, `/\`)
	}
	return strings.TrimRight(place, `/\`)
}

// folderOf is the folder an archive is written to ("" for one written
// where the command runs, or to standard output).
func folderOf(archive string) string {
	if archive == "" || archive == "-" {
		return ""
	}
	d, _ := splitLast(archive)
	return strings.TrimRight(d, `/\`)
}

func lastName(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

func letters(s string) bool {
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return s != ""
}

// copyWords is the command w from its copy tool on: a script host running
// a script named like one (python3.13 /usr/bin/borg create …, borg being
// a Python script) starts at the script, which is the tool. Anything else
// is w as it is.
func copyWords(w []string) []string {
	if len(w) < 2 || CopyTool(w[0]) || !ScriptHost(w[0]) {
		return w
	}
	for i := 1; i < len(w) && i <= 4; i++ {
		switch {
		case strings.HasPrefix(w[i], "-"):
			continue // (the host's own options: python3 -u, -B)
		case CopyTool(w[i]):
			return w[i:]
		}
		return w
	}
	return w
}

// CopyScript is the script, named like a copy tool, that the script host
// image runs with cmd (python3.13 /usr/bin/borg create …: /usr/bin/borg),
// written as a full path; "" for none. It's the copy tool of that backup
// (BackupRuleTool).
func CopyScript(image, cmd string) string {
	if CopyTool(image) || !ScriptHost(image) {
		return ""
	}
	w := splitCommand(cmd)
	c := copyWords(w)
	if len(c) == len(w) || len(c) == 0 || !(strings.HasPrefix(c[0], "/") || len(c[0]) > 2 && c[0][1] == ':') {
		return ""
	}
	return c[0]
}

// BackupRuleTool reports whether r is about a copy tool (a backup: its
// command's own dated or numbered names change each run): the program, or
// the script it pinned that's named like one (CopyScript).
func BackupRuleTool(r config.IgnoreRule) bool {
	return CopyTool(r.Path) || r.Script != "" && ScriptHost(r.Path) && CopyTool(r.Script)
}

// SettingsBackup applies a recorded host restriction to the backup tool,
// including a script such as borg run by Python.
func SettingsBackup(r config.IgnoreRule, image string) bool {
	// If the rule could only record the starter's command, it cannot
	// check where the tool itself was told to send.
	return (r.CommandLine == "" && r.StarterSHA256 != "" && BackupRuleTool(r)) ||
		SettingsTool(image) || (r.ScriptSHA256 != "" && ScriptHost(image) && SettingsTool(r.Script))
}
