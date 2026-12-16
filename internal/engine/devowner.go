package engine

// The owners of developer keys (docs/typed-and-budget.md, "Who owns which
// store"). A developer key is read by its own tools as their everyday work:
// ssh opens your SSH key for every git push, git's credential helpers read
// git's credentials, gpg its keyring, kubectl the cluster login. Those reads
// are the owner at work, like Chrome reading Chrome's passwords: never
// judged, never counted, no click. Round 2 froze plain ssh as "Possible
// stealer" (re-check 2, 2026-12-14): that's what this fixes.
//
// An owner is known by its name AND where it is (devOwner): the system's
// own program, or one installed where only an administrator can put it
// (signed, on macOS, where any administrator may write). Never by its name
// alone: a program named ssh in your home folder, Downloads or a temporary
// folder is anyone's, and reads your keys as a stranger.
//
// Round 5 (re-check 4): what an owner's own words say (its command line,
// its place in your folders) can be arranged by whoever starts it. So:
//   - an owner that opens a secret file named on its own command line is
//     copying it, not using it: no owner for that read (namesStore);
//   - an owner's read is credited to what started it (ownerStarter in
//     ownerstart.go): quiet only when everything above it, up to your
//     typed terminal, a coding agent or an installed app, is vouched for;
//     with a program nothing vouches for in that chain, the read is that
//     program's own read, judged as if it had opened the file itself;
//   - an owner known only by a package manager's record in your folders
//     (byRecord) is quiet only that way, and its reads still count toward
//     the kinds-a-day and burst rules of what started it.

import (
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// devOwners are each developer key kind's own tools (baits.DeveloperKind),
// by file name, lower case, without .exe. A name ending in "-" stands for
// every name it begins ("git-credential-": osxkeychain, manager, libsecret).
var devOwners = map[string][]string{
	// (Not scp or sftp: their ssh child opens the key to log in, so scp
	// or sftp opening a private key is copying the file itself; re-check 3.)
	"ssh":    {"ssh", "ssh-add", "ssh-agent", "ssh-keygen", "ssh-keysign", "ssh-pkcs11-helper", "ssh-sk-helper"},
	"git":    {"git", "git-credential-", "git-remote-http", "git-remote-https", "git-credential-manager", "git-credential-manager-core"},
	"gpg":    {"gpg", "gpg2", "gpg-agent", "gpgsm", "scdaemon", "keyboxd", "gpgconf", "dirmngr", "gpg-connect-agent"},
	"aws":    {"aws", "aws_completer", "session-manager-plugin", "aws-iam-authenticator"},
	"gcloud": {"gcloud", "gsutil", "bq", "gke-gcloud-auth-plugin", "docker-credential-gcloud"},
	"azure":  {"az", "kubelogin", "azd"},
	"kube": {"kubectl", "kubelogin", "helm", "k9s", "kubectx", "kubens", "minikube", "kind", "oc", "kubeadm",
		"gke-gcloud-auth-plugin", "aws-iam-authenticator"},
	"docker": {"docker", "docker-credential-", "com.docker.backend", "com.docker.build", "docker-compose", "docker-buildx", "podman",
		"nerdctl", "colima", "lima", "limactl"},
	// The registry tokens, one kind per store (re-check 4: a pip owned
	// .npmrc). npm, yarn and pnpm are often node running their script, pip
	// and twine python: devRegistryScripts.
	"npm":   {"bun", "pnpm", "yarn"},
	"pypi":  {"uv", "poetry", "twine", "pdm", "hatch"},
	"cargo": {"cargo"},
}

// devRegistryScripts are the package managers that run in an interpreter,
// by their script's file name: the package manager reading its own
// registry token (.npmrc, .pypirc) is its owner.
var devRegistryScripts = map[string]map[string]bool{
	"npm":  set("npm-cli.js", "npx-cli.js", "yarn.js", "yarn.cjs", "pnpm.cjs", "pnpm.mjs", "pnpm.js", "corepack.js"),
	"pypi": set("pip", "pip3", "twine", "poetry", "pdm", "hatch", "flit"),
}

// nodeManagers are the folders node version managers install node in, in
// your home: a node there is where you put it, as Homebrew's is. Anchored
// at a protected person's home folder (re-check 4: any path merely holding
// "/.nvm/versions/node/" was taken).
var nodeManagers = []string{"/.nvm/versions/node/", "/.volta/tools/image/node/", "/fnm/node-versions/", "/.asdf/installs/nodejs/",
	"/mise/installs/node/", "/.nodenv/versions/",
	"/appdata/roaming/nvm/", "/appdata/local/volta/tools/image/node/"} // (nvm-windows, Volta on Windows)

// registryOwner says why the interpreter image (signed as sig), running
// cmdline, is the package manager reading its own registry login ("" if
// it isn't). Re-check 3: any script named npm-cli.js, and every "python3
// -m pip", were. Now:
//   - npm (npx, yarn, pnpm, corepack): node's own copy, by real path,
//     under that node's own prefix (lib/node_modules on macOS and Linux,
//     node_modules next to node.exe on Windows), with node where the system,
//     an administrator, a package manager or a node version manager put it;
//   - pip, twine, poetry…: their launcher script where an administrator or
//     a package manager put it, or in a Python environment whose pyvenv.cfg
//     names this interpreter's own folder. "python -m pip" or "-m twine" is
//     no owner (the module could be any file on the way to it).
func registryOwner(cls *classify.Classifier, kind, image string, sig provenance.Result, cmdline string, homes []string) devOwnership {
	s := scriptOf(cmdline)
	if s == "" || !filepath.IsAbs(s) || dropZone(s) || moduleOf(cmdline) != "" {
		return devOwnership{}
	}
	rs := realPath(s)
	base := strings.ToLower(filepath.Base(rs))
	if !devRegistryScripts[kind][strings.TrimSuffix(base, ".exe")] {
		return devOwnership{}
	}
	ri := realPath(image)
	if strings.HasPrefix(strings.ToLower(filepath.Base(ri)), "node") {
		if kind != "npm" {
			return devOwnership{}
		}
		vouched := vouchedPlace(cls, image, sig)
		placed := vouched || pkgOwned(image, homes) != ""
		placed = placed || underNodeManager(ri, homes)
		if !placed {
			return devOwnership{}
		}
		for _, img := range []string{image, ri} {
			var mods string
			if runtime.GOOS == "windows" {
				mods = filepath.Join(filepath.Dir(img), "node_modules")
			} else {
				mods = filepath.Join(filepath.Dir(filepath.Dir(img)), "lib", "node_modules")
			}
			if under(rs, realPath(mods)) {
				return devOwnership{"the package manager reading its own registry login (node's own " + base + ")",
					!(vouched && cls != nil && !cls.UserWritable(rs))}
			}
		}
		return devOwnership{}
	}
	if kind != "pypi" {
		return devOwnership{}
	}
	if cls != nil && !cls.UserWritable(rs) && vouchedPlace(cls, image, sig) {
		return devOwnership{"the package manager reading its own registry login (" + base + ", where only an administrator puts it)", false}
	}
	if how := pkgOwned(rs, homes); how != "" {
		return devOwnership{"the package manager reading its own registry login (" + base + ", " + how + ")", true}
	}
	// In a Python environment: its own launcher, in the environment's own
	// bin (Scripts) folder, run by that environment's own interpreter link
	// (as started, in that same folder), whose pyvenv.cfg names the real
	// interpreter's folder.
	bin := filepath.Dir(rs)
	env := filepath.Dir(bin)
	if !sameDir(realPath(filepath.Dir(image)), bin) {
		return devOwnership{}
	}
	if cfg, err := os.ReadFile(filepath.Join(env, "pyvenv.cfg")); err == nil {
		for _, l := range strings.Split(string(cfg), "\n") {
			k, v, ok := strings.Cut(l, "=")
			if ok && strings.TrimSpace(k) == "home" && sameDir(realPath(strings.TrimSpace(v)), filepath.Dir(ri)) {
				return devOwnership{"the package manager reading its own registry login (" + base + ", in its own Python environment)", true}
			}
			// (Windows: the environment's python.exe is a small launcher of
			// its own, not a link: its home is where the python.exe it
			// starts is. Re-check 5 row 16.)
			if ok && runtime.GOOS == "windows" && strings.TrimSpace(k) == "home" && strings.EqualFold(filepath.Base(ri), "python.exe") &&
				fileExists(filepath.Join(strings.TrimSpace(v), "python.exe")) {
				return devOwnership{"the package manager reading its own registry login (" + base + ", in its own Python environment)", true}
			}
		}
	}
	return devOwnership{}
}

// underNodeManager reports whether p (a real path) is a node version
// manager's, in one of homes.
func underNodeManager(p string, homes []string) bool {
	low := strings.ToLower(filepath.ToSlash(p))
	for _, h := range homes {
		if h == "" {
			continue
		}
		for _, hh := range []string{h, realPath(h)} {
			hl := strings.ToLower(filepath.ToSlash(filepath.Clean(hh)))
			for _, m := range nodeManagers {
				if strings.HasPrefix(low, hl+m) {
					return true
				}
			}
		}
	}
	return false
}

// under reports whether p is inside dir.
func under(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}

func sameDir(a, b string) bool {
	if runtime.GOOS != "linux" {
		return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
	}
	return filepath.Clean(a) == filepath.Clean(b)
}

// devOwnership is why a program is a store's owner ("" when it isn't), and
// whether it is one only by a package manager's record in folders of yours
// (byRecord), not by a place only an administrator writes.
type devOwnership struct {
	why      string
	byRecord bool
}

// ownerUseSwitches name the file or folder an owner is told to USE as its
// own (its key, its config, its home): naming the store there is the
// owner at work, not a copy.
var ownerUseSwitches = set("--kubeconfig", "--homedir", "--config", "--keyring", "--secret-keyring", "--key-file",
	"--credential-file", "--credentials-file", "--gpgconf", "--docker-config")

// namesStore reports whether an owner of kind, run as cmdline, named the
// store file path it opened (or a folder holding it, your home folder
// included) on its own command line, other than as the file it is told to
// use: then it is copying that file (aws s3 cp ~/.aws/credentials …,
// kubectl cp ~/.kube/config …), not using it (re-check 4: one rule for
// every way of sending, in place of a word list). The SSH tools are the
// exception: ssh -i, ssh-add and ssh-keygen -f name the key they use, and
// none of them sends a file (scp and sftp aren't owners). A relative path
// is taken in dir, the folder it runs in (round 6, re-check 5: "aws s3 cp
// credentials s3://…" in ~/.aws, "." and ".." too), through links; the
// value after any "=" counts as a name (key=~/.kube/config). Where dir
// isn't known (a reader that had ended: the record keeps no folder), a
// relative path counts when the store's path ends with it, and a bare word
// never does (kubectl config view isn't the file named config). Out of
// reach: a name that comes from a config file or the environment.
func namesStore(kind, cmdline, path, dir string, homes []string) bool {
	if kind == "ssh" || path == "" {
		return false
	}
	p := filepath.Clean(path)
	args := splitArgs(cmdline)
	for i := 1; i < len(args); i++ {
		a := args[i]
		if ownerUseSwitches[a] {
			i++ // (its value is the file to use)
			continue
		}
		if strings.HasPrefix(a, "-") {
			k, v, ok := strings.Cut(a, "=")
			if !ok || ownerUseSwitches[k] {
				continue
			}
			a = v
		}
		names := []string{a}
		for j := 0; j < len(a); j++ {
			if a[j] == '=' && j+1 < len(a) {
				names = append(names, a[j+1:]) // (key=value: the value too)
			}
		}
		var all []string
		for _, a := range names {
			for _, pre := range []string{"fileb://", "file://", "@"} {
				a = strings.TrimPrefix(a, pre)
			}
			if a != "" {
				all = append(all, expandHome(a, homes)...)
			}
		}
		for _, n := range all {
			if !filepath.IsAbs(n) && dir != "" {
				n = filepath.Join(dir, n) // (in the folder it runs in)
			}
			if !filepath.IsAbs(n) {
				if !strings.ContainsAny(n, `/\`) {
					continue // (a bare word: kubectl config view names no file)
				}
				c := filepath.Clean(n)
				if c != "." && !strings.HasPrefix(c, "..") && strings.HasSuffix(strings.ToLower(p), strings.ToLower(string(filepath.Separator)+c)) {
					return true
				}
				continue
			}
			n = filepath.Clean(n)
			for _, d := range []string{n, realPath(n)} {
				if sameDir(d, p) || under(p, d) {
					return true
				}
			}
		}
	}
	return false
}

// expandHome is a, with a leading ~ or $HOME as each home folder.
func expandHome(a string, homes []string) []string {
	for _, pre := range []string{"~", "$HOME", "${HOME}", "%USERPROFILE%"} {
		if a == pre || strings.HasPrefix(a, pre+"/") || strings.HasPrefix(a, pre+`\`) {
			var out []string
			for _, h := range homes {
				if h != "" {
					out = append(out, h+a[len(pre):])
				}
			}
			return out
		}
	}
	return []string{a}
}

// devOwner says why image (pid, signed as sig) is the owner of a developer
// key of kind ("" if it isn't), any file of that kind's store.
func (e *Engine) devOwner(cls *classify.Classifier, kind string, pid uint32, image string, sig provenance.Result) string {
	return e.devOwnerOf(cls, kind, pid, image, sig, "").why
}

// devOwnerOf is devOwner for the read of path: no owner when its command
// line names that file (namesStore).
func (e *Engine) devOwnerOf(cls *classify.Classifier, kind string, pid uint32, image string, sig provenance.Result, path string) devOwnership {
	if kind == "" || image == "" {
		return devOwnership{}
	}
	homes := e.homes()
	cmd := e.Ops.CommandLine(pid)
	dir := ""
	if pid != 0 && cmd != "" {
		dir = processDir(pid)
	}
	if namesStore(kind, cmd, path, dir, homes) {
		return devOwnership{}
	}
	n := copyName(image)
	named := false
	for _, o := range devOwners[kind] {
		if n == o || (strings.HasSuffix(o, "-") && strings.HasPrefix(n, o)) {
			named = true
		}
	}
	if !named && (kind == "npm" || kind == "pypi") && classify.ScriptHost(filepath.Base(image)) {
		return registryOwner(cls, kind, image, sig, cmd, homes)
	}
	if !named && classify.ScriptHost(filepath.Base(image)) {
		return interpOwner(cls, kind, image, sig, cmd, homes)
	}
	if !named {
		return devOwnership{}
	}
	if vouchedPlace(cls, image, sig) {
		return devOwnership{"its own tool (" + baseName(image) + "), where only an administrator puts it", false}
	}
	// (A sending, packing or copying tool is never an owner by a place of
	// yours. ssh, the client, for SSH keys only: it opens a private key
	// only to log in with it; re-check 4, Homebrew's and Scoop's ssh at
	// every git push.)
	if carrier(n) && !(kind == "ssh" && n == "ssh") {
		return devOwnership{}
	}
	if how := pkgOwned(image, homes); how != "" {
		return devOwnership{"its own tool (" + baseName(image) + "), " + how, true}
	}
	return devOwnership{}
}

// homes are the home folders of the people ABA protects.
func (e *Engine) homes() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	if e.cfg != nil && e.cfg.User.Profile != "" {
		out = append(out, e.cfg.User.Profile)
	}
	for _, u := range e.byAccount {
		if u.Profile != "" && !slices.Contains(out, u.Profile) {
			out = append(out, u.Profile)
		}
	}
	return out
}

// carrier reports whether a program named n sends, packs or copies what
// it reads (budget.go's lists).
func carrier(n string) bool { return budgetSenders[n] || budgetArchivers[n] || budgetCopiers[n] }

// Package managers that install into folders of yours (re-check 3: most
// developers' gpg, kubectl and aws come from Homebrew or pipx). A program
// there is the owner of its own kind of key only, never of anything else,
// and only where the package manager put it, by its real place (links
// followed) and the package manager's own record of installing it:
// Homebrew's INSTALL_RECEIPT.json in the formula's version folder (a
// cask's .metadata), pipx's pipx_metadata.json in the package's own
// environment. Never a bare name, nor a link someone else can point.
// (A program running as you can write those folders too: what that gains
// is in docs/typed-and-budget.md, "Owners in folders of yours".)

// brewPrefixes are Homebrew's own folders, per system: /opt/homebrew and
// /usr/local on macOS; linuxbrew's /home/linuxbrew/.linuxbrew on Linux, and
// .linuxbrew in a protected person's home folder (brewHomePrefix). Never
// any folder merely named .linuxbrew (re-check 4). A variable for the tests.
var brewPrefixes = func() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{"/opt/homebrew", "/usr/local"}
	case "linux":
		return []string{"/home/linuxbrew/.linuxbrew"}
	}
	return nil
}()

// brewHomePrefix is linuxbrew's folder in a home folder (Linux only).
const brewHomePrefix = ".linuxbrew"

// realPath is p with its links followed (p itself if it can't be).
func realPath(p string) string {
	if r, err := filepath.EvalSymlinks(p); err == nil {
		return r
	}
	return p
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// brewPackage is the Homebrew formula or cask p's real path belongs to (""
// if none, or Homebrew has no record of installing it).
func brewPackage(p string, homes []string) string {
	return brewPackageAt(filepath.ToSlash(realPath(p)), homes)
}

// brewPackageAt is brewPackage for r as it is (links not followed: a
// Homebrew venv's python is a link out of its formula's folder).
func brewPackageAt(r string, homes []string) string {
	r = filepath.ToSlash(r)
	prefixes := append([]string(nil), brewPrefixes...)
	if runtime.GOOS == "linux" {
		for _, h := range homes {
			if h != "" {
				prefixes = append(prefixes, filepath.Join(h, brewHomePrefix))
			}
		}
	}
	for _, kind := range []string{"/Cellar/", "/Caskroom/"} {
		i := strings.Index(r, kind)
		if i <= 0 {
			continue
		}
		prefix := r[:i]
		known := false
		for _, b := range prefixes {
			known = known || prefix == filepath.ToSlash(b) || prefix == filepath.ToSlash(realPath(b))
		}
		parts := strings.Split(r[i+len(kind):], "/")
		if !known || len(parts) < 3 || parts[0] == "" || parts[1] == "" || strings.HasPrefix(parts[0], ".") {
			continue
		}
		record := prefix + kind + parts[0] + "/" + parts[1] + "/INSTALL_RECEIPT.json"
		if kind == "/Caskroom/" {
			record = prefix + kind + parts[0] + "/.metadata"
		}
		if fileExists(filepath.FromSlash(record)) {
			return parts[0]
		}
	}
	return ""
}

// pipxPackage is the pipx package p's real path belongs to ("" if none, or
// pipx has no record of it).
func pipxPackage(p string) string {
	r := filepath.ToSlash(realPath(p))
	const venvs = "/pipx/venvs/"
	i := strings.Index(strings.ToLower(r), venvs)
	if i < 0 {
		return ""
	}
	pkg, _, _ := strings.Cut(r[i+len(venvs):], "/")
	if pkg == "" || !fileExists(filepath.FromSlash(r[:i+len(venvs)]+pkg+"/pipx_metadata.json")) {
		return ""
	}
	return pkg
}

// pkgOwned says how a package manager of yours put p where it is ("" if
// none did): "installed by Homebrew (gnupg)".
func pkgOwned(p string, homes []string) string {
	if dropZone(p) {
		return ""
	}
	if b := brewPackage(p, homes); b != "" {
		return "installed by Homebrew (" + b + ")"
	}
	if x := pipxPackage(p); x != "" {
		return "installed by pipx (" + x + ")"
	}
	if x := scoopPackage(p, homes); x != "" {
		return "installed by Scoop (" + x + ")"
	}
	if x := rustupToolchain(p, homes); x != "" {
		return "installed by rustup (" + x + ")"
	}
	return ""
}

// rustupToolchain is the rustup toolchain p's real path belongs to (""
// if none, or rustup has no record of installing it): in a protected
// person's own .rustup/toolchains/<toolchain>/bin folder, with rustup's
// record of the toolchain's parts (lib/rustlib/components) there. (Round
// 6, re-check 5 row 17: cargo publish had its one look a day.)
func rustupToolchain(p string, homes []string) string {
	r := filepath.Clean(realPath(p))
	for _, h := range homes {
		if h == "" {
			continue
		}
		for _, hh := range []string{h, realPath(h)} {
			tcs := filepath.Join(hh, ".rustup", "toolchains")
			rel, err := filepath.Rel(tcs, r)
			if err != nil || strings.HasPrefix(rel, "..") {
				continue
			}
			parts := strings.Split(rel, string(filepath.Separator))
			if len(parts) == 3 && parts[1] == "bin" && fileExists(filepath.Join(tcs, parts[0], "lib", "rustlib", "components")) {
				return parts[0]
			}
		}
	}
	return ""
}

// scoopPackage is the Scoop app p's real path belongs to ("" if none, or
// Scoop has no record of it): Windows, in a protected person's own
// scoop\apps\<app>\<version> folder ("current" is a link to it), with
// Scoop's install.json there.
func scoopPackage(p string, homes []string) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	r := filepath.Clean(realPath(p))
	for _, h := range homes {
		if h == "" {
			continue
		}
		apps := filepath.Join(h, "scoop", "apps")
		rel, err := filepath.Rel(apps, r)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		parts := strings.Split(rel, string(filepath.Separator))
		if len(parts) < 3 || parts[0] == "" || parts[1] == "" {
			continue
		}
		if fileExists(filepath.Join(apps, parts[0], parts[1], "install.json")) {
			return parts[0]
		}
	}
	return ""
}

// sdkLaunchers are the developer tools that are a script run by an
// interpreter (the reading process is python, not gcloud): their launcher
// script, by the end of its real path, per kind.
var sdkLaunchers = map[string][]string{
	"gcloud": {"/google-cloud-sdk/lib/gcloud.py", "/google-cloud-sdk/bin/bootstrapping/gsutil.py", "/google-cloud-sdk/bin/bootstrapping/bq.py"},
}

// sdkModules: the same, run as a module of an interpreter that is the
// package's own (the Azure CLI: python -Im azure.cli), with the package's
// folder as it installs it.
var sdkModules = map[string]struct {
	module string
	brew   string   // its Homebrew formula
	dirs   []string // where its own installers put it (folders only an administrator writes)
}{
	"azure": {"azure.cli", "azure-cli", []string{"/opt/az/", "/microsoft sdks/azure/cli2/", "/usr/lib/azure-cli/"}},
}

// interpOwner says why the interpreter image (signed as sig), running
// cmdline, is the owner of a developer key of kind (none if it isn't): its
// own launcher script, in the tool's own folder, run by an interpreter
// where the system, an administrator or a package manager put it, or (the
// Google Cloud SDK) by the SDK's own bundled interpreter.
func interpOwner(cls *classify.Classifier, kind, image string, sig provenance.Result, cmdline string, homes []string) devOwnership {
	vouched := vouchedPlace(cls, image, sig)
	if m, ok := sdkModules[kind]; ok && moduleOf(cmdline) == m.module {
		// (Its own launcher runs it isolated, -I: no PYTHONPATH, no user
		// site-packages to slip a module named azure.cli in.)
		if !isolated(cmdline) {
			return devOwnership{}
		}
		// (Homebrew's: its own environment's python, a link out of the
		// formula's folder, as started.)
		if brewPackageAt(image, homes) == m.brew || brewPackage(image, homes) == m.brew {
			return devOwnership{"its own tool (" + m.module + "), installed by Homebrew (" + m.brew + ")", true}
		}
		// (The system names the program by its real file, Homebrew's
		// python; the link it was started by, in the formula's own
		// environment, is the first word of its command line: taken only
		// when it leads to that very file.)
		if f := splitArgs(cmdline); len(f) > 0 && filepath.IsAbs(f[0]) && f[0] != image &&
			brewPackageAt(f[0], homes) == m.brew && sameFile(f[0], image) {
			return devOwnership{"its own tool (" + m.module + "), installed by Homebrew (" + m.brew + ")", true}
		}
		r := strings.ToLower(filepath.ToSlash(realPath(image)))
		for _, d := range m.dirs {
			if strings.Contains(r, d) && vouched {
				return devOwnership{"its own tool (" + m.module + "), where only an administrator puts it", false}
			}
		}
		return devOwnership{}
	}
	s := scriptOf(cmdline)
	if s == "" || !filepath.IsAbs(s) || dropZone(s) {
		return devOwnership{}
	}
	rs := realPath(s)
	low := strings.ToLower(filepath.ToSlash(rs))
	sdk := ""
	for _, l := range sdkLaunchers[kind] {
		if strings.HasSuffix(low, l) {
			sdk = rs[:len(rs)-len(l)] + "/google-cloud-sdk"
		}
	}
	bundled := false
	if sdk != "" {
		// (Google's own installer runs the SDK with the Python it brings,
		// in the SDK's own folder: platform/bundledpython*.)
		ri := strings.ToLower(filepath.ToSlash(realPath(image)))
		bundled = strings.HasPrefix(ri, strings.ToLower(filepath.ToSlash(sdk))+"/platform/bundledpython")
	}
	if !vouched && !bundled && pkgOwned(image, homes) == "" {
		return devOwnership{}
	}
	n := strings.TrimSuffix(strings.ToLower(filepath.Base(rs)), ".py")
	named := false
	for _, o := range devOwners[kind] {
		named = named || n == o
	}
	switch {
	case sdk != "" && vouched && cls != nil && !cls.UserWritable(rs):
		return devOwnership{"its own tool (" + baseName(rs) + "), where only an administrator puts it", false}
	case sdk != "":
		if how := pkgOwned(rs, homes); how != "" {
			return devOwnership{"its own tool (" + baseName(rs) + "), " + how, true}
		}
		if fileExists(filepath.Join(filepath.FromSlash(sdk), ".install")) {
			// (Its own installer's record in the SDK's folder in your home.)
			return devOwnership{"its own tool (" + baseName(rs) + "), installed by its own installer", true}
		}
	case named && !carrier(n) && vouched && cls != nil && !cls.UserWritable(rs):
		return devOwnership{"its own tool (" + baseName(rs) + "), where only an administrator puts it", false}
	case named && !carrier(n):
		if how := pkgOwned(rs, homes); how != "" {
			return devOwnership{"its own tool (" + baseName(rs) + "), " + how, true}
		}
	}
	return devOwnership{}
}

// isolated reports whether an interpreter's command line runs it isolated
// (-I, alone or with other one-letter switches: -Im, -IBm).
func isolated(cmdline string) bool {
	f := splitArgs(cmdline)
	for i := 1; i < len(f); i++ {
		a := f[i]
		if !strings.HasPrefix(a, "-") {
			return false
		}
		if !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "I") {
			return true
		}
	}
	return false
}

// moduleOf is the module an interpreter's command line runs (-m, -Im,
// -IBm…), "" if none.
func moduleOf(cmdline string) string {
	f := splitArgs(cmdline)
	for i := 1; i+1 < len(f); i++ {
		a := f[i]
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "m") {
			return f[i+1]
		}
		if !strings.HasPrefix(a, "-") {
			return ""
		}
	}
	return ""
}

// vouchedPlace reports whether image is where only the system or an
// administrator puts programs: the system's own, a package's, Program
// Files; on macOS a signed one in /Applications or a root-only folder.
// Never a folder you (or a program running as you) can write to, nor one
// programs are dropped in to run once.
func vouchedPlace(cls *classify.Classifier, image string, sig provenance.Result) bool {
	if cls == nil || image == "" || dropZone(image) {
		return false
	}
	if cls.SystemBinary(image) {
		return true
	}
	if cls.UserWritable(image) {
		return false
	}
	if runtime.GOOS == "darwin" {
		return sig.Valid // (any administrator may write in /Applications: with a signature only)
	}
	return true
}

// scriptOf is the script an interpreter's command line runs: its first
// argument that isn't a switch ("node /usr/lib/node_modules/npm/bin/npm-cli.js
// install" -> the npm-cli.js path; "python3 -m pip" -> "pip").
func scriptOf(cmdline string) string {
	f := splitArgs(cmdline)
	for i := 1; i < len(f); i++ {
		a := f[i]
		switch {
		case a == "-m" && i+1 < len(f):
			return f[i+1]
		case (a == "-W" || a == "-X" || a == "-Q") && i+1 < len(f):
			i++ // (a switch with a value)
			continue
		case strings.HasPrefix(a, "-"):
			continue
		}
		return a
	}
	return ""
}

// splitArgs splits a command line at spaces, keeping "quoted parts" whole.
func splitArgs(s string) []string {
	var out []string
	var b strings.Builder
	q := false
	for _, r := range s {
		switch {
		case r == '"':
			q = !q
		case r == ' ' && !q:
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// packageDirs are where installed packages keep their code: a script from
// there reading your keys is a package's doing, not yours.
var packageDirs = []string{"/node_modules/", "\\node_modules\\", "/site-packages/", "\\site-packages\\", "/dist-packages/",
	"\\dist-packages\\"}

// installSteps are the package managers' install commands, by the tool and
// its command word ("npm install", "pip install", "yarn add").
var installSteps = map[string][]string{
	"npm-cli.js": {"install", "i", "ci", "add", "rebuild", "update", "exec", "x"}, "npx-cli.js": nil,
	"yarn.js": {"install", "add", ""}, "yarn.cjs": {"install", "add", ""}, "yarn": {"install", "add", ""},
	"pnpm.cjs": {"install", "i", "add", "rebuild"}, "pnpm.mjs": {"install", "i", "add", "rebuild"}, "pnpm": {"install", "i", "add", "rebuild"},
	"bun": {"install", "i", "add"}, "pip": {"install", "wheel", "download"}, "pip3": {"install", "wheel", "download"},
	"setup.py": nil, "uv": {"pip", "add", "sync", "run"}, "poetry": {"install", "add"},
}

// installStep says what package step the interpreter pid runs in (""
// when it isn't one): a script inside an installed package
// (node_modules, site-packages), or anything run under a package
// manager's install (npm's lifecycle scripts, pip building a package).
// From the command lines ABA can see: the reader's and its starters'.
func (e *Engine) installStep(cls *classify.Classifier, pid uint32) string {
	if s := scriptOf(e.Ops.CommandLine(pid)); s != "" {
		for _, d := range packageDirs {
			if strings.Contains(strings.ToLower(s), d) {
				return "a script inside an installed package (" + s + ")"
			}
		}
	}
	var chain []uint32
	var above []procinfo.Ancestor
	if cls != nil && cls.Ancestors != nil {
		above = cls.Ancestors(pid)
	} else {
		above = e.ancestors(pid)
	}
	above, _ = reportSure(above) // (candidate 4's starter rule, step 11; combine-e)
	for _, a := range above {
		chain = append(chain, a.PID)
	}
	for _, p := range chain {
		f := splitArgs(e.Ops.CommandLine(p))
		for i, a := range f {
			n := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.ReplaceAll(a, "\\", "/")), ".exe"))
			words, ok := installSteps[n]
			if !ok || (i > 0 && !classify.ScriptHost(filepath.Base(f[0])) && f[i-1] != "-m") {
				continue
			}
			if words == nil {
				return "a package's install step (" + n + ")"
			}
			next := ""
			if i+1 < len(f) {
				next = strings.ToLower(f[i+1])
			}
			for _, w := range words {
				if next == w {
					return "a package's install step (" + strings.TrimSpace(n+" "+next) + ")"
				}
			}
		}
	}
	return ""
}

// sameFile reports whether a and b are one file (a link and where it leads).
func sameFile(a, b string) bool {
	x, err1 := os.Stat(a)
	y, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(x, y)
}
