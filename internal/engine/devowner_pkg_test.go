package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// pkgTree makes files (with their folders) under root; a name ending in
// "@" + target is a link to target.
func pkgTree(t *testing.T, root string, files ...string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// pkgDir is a fresh folder outside the drop folders (/tmp is one on Linux,
// and nothing installed there is anyone's owner).
func pkgDir(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		// (Folders root makes are an administrator's: not "folders of
		// yours", which these tests are about. Run them as a person.)
		t.Skip("run as root: every folder made here is an administrator's")
	}
	// (Not /tmp: a drop zone on Linux. The package folder, else the home
	// folder, whichever can be written.)
	wd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	for _, base := range []string{wd, home} {
		if base == "" || dropZone(base) {
			continue
		}
		if d, err := os.MkdirTemp(base, ".pkgtest-"); err == nil {
			t.Cleanup(func() { os.RemoveAll(d) })
			return d
		}
	}
	t.Skip("no folder outside the temporary ones to write in")
	return ""
}

func pkgLink(t *testing.T, target, link string) {
	t.Helper()
	os.MkdirAll(filepath.Dir(link), 0o755)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// Re-check 3, proved: a developer whose gpg and kubectl come from Homebrew
// and who runs gcloud (python) was held every day: none were owners.
// Installed the usual way (Homebrew, linuxbrew, pipx, the SDK's own
// installer), each is the owner of its own kind only, by its real place
// and the package manager's record; never by a bare name or a link.
func TestOwnersInstalledTheUsualWay(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Homebrew and pipx layouts: macOS and Linux (Windows installs these in Program Files)")
	}
	brew := pkgDir(t)
	old := brewPrefixes
	brewPrefixes = append([]string{brew}, old...)
	t.Cleanup(func() { brewPrefixes = old })
	pkgTree(t, brew, "Cellar/gnupg/2.4.5/bin/gpg", "Cellar/gnupg/2.4.5/INSTALL_RECEIPT.json",
		"Cellar/kubernetes-cli/1.31/bin/kubectl", "Cellar/kubernetes-cli/1.31/INSTALL_RECEIPT.json",
		"Cellar/openssh/9.9/bin/ssh", "Cellar/openssh/9.9/INSTALL_RECEIPT.json",
		"Cellar/fakegpg/1.0/bin/gpg", // (no record: Homebrew didn't install it)
		"Cellar/python@3.12/3.12.7/bin/python3.12", "Cellar/python@3.12/3.12.7/INSTALL_RECEIPT.json",
		"Cellar/azure-cli/2.67/libexec/bin/python", "Cellar/azure-cli/2.67/INSTALL_RECEIPT.json",
		"Cellar/azure-cli/2.68/INSTALL_RECEIPT.json",
		"Caskroom/google-cloud-sdk/502.0/google-cloud-sdk/lib/gcloud.py", "Caskroom/google-cloud-sdk/.metadata/x")
	pkgLink(t, filepath.Join(brew, "Cellar/gnupg/2.4.5/bin/gpg"), filepath.Join(brew, "bin/gpg"))
	pkgLink(t, filepath.Join(brew, "Cellar/kubernetes-cli/1.31/bin/kubectl"), filepath.Join(brew, "bin/kubectl"))
	// (Homebrew's az as it really is: its environment's python is a link
	// to python@3.12's, out of the formula's folder; re-check 4.)
	pkgLink(t, filepath.Join(brew, "Cellar/python@3.12/3.12.7/bin/python3.12"), filepath.Join(brew, "Cellar/azure-cli/2.68/libexec/bin/python"))
	home := pkgDir(t)
	pkgTree(t, home, ".local/pipx/venvs/awscli/bin/aws", ".local/pipx/venvs/awscli/bin/python", ".local/pipx/venvs/awscli/pipx_metadata.json",
		"google-cloud-sdk/lib/gcloud.py", "google-cloud-sdk/.install/core.manifest",
		"google-cloud-sdk/platform/bundledpythonunix/bin/python3",
		".cache/x/google-cloud-sdk/lib/gcloud.py", ".cache/x/gpg")
	pkgLink(t, filepath.Join(home, ".local/pipx/venvs/awscli/bin/aws"), filepath.Join(home, ".local/bin/aws"))
	pkgLink(t, filepath.Join(home, ".cache/x/gpg"), filepath.Join(home, ".cache/y/Cellar/gnupg/2.4.5/bin/gpg"))

	e, ops, _ := realLevel(t, config.RealDataStandard)
	e.mu.Lock()
	cls := e.classifierLocked("")
	e.mu.Unlock()
	py := filepath.Join(brew, "Cellar/python@3.12/3.12.7/bin/python3.12")
	d := &devOps{realOps: ops, cmd: map[uint32]string{
		10: py + " -S -W ignore " + filepath.Join(brew, "Caskroom/google-cloud-sdk/502.0/google-cloud-sdk/lib/gcloud.py") + " auth list",
		11: py + " " + filepath.Join(home, "google-cloud-sdk/lib/gcloud.py") + " container clusters list",
		12: filepath.Join(home, ".local/pipx/venvs/awscli/bin/python") + " " + filepath.Join(home, ".local/bin/aws") + " s3 ls",
		13: filepath.Join(brew, "Cellar/azure-cli/2.67/libexec/bin/python") + " -Im azure.cli account show",
		20: py + " " + filepath.Join(home, ".cache/x/google-cloud-sdk/lib/gcloud.py") + " auth list",
		21: py + " " + filepath.Join(brew, "Caskroom/google-cloud-sdk/502.0/google-cloud-sdk/lib/gcloud.py") + " auth print-access-token",
		22: py + " -Im azure.cli account show",
		23: "/tmp/python3 " + filepath.Join(home, "google-cloud-sdk/lib/gcloud.py") + " auth list",
		14: filepath.Join(brew, "Cellar/azure-cli/2.68/libexec/bin/python") + " -Im azure.cli account get-access-token",
		15: filepath.Join(home, "google-cloud-sdk/platform/bundledpythonunix/bin/python3") + " " + filepath.Join(home, "google-cloud-sdk/lib/gcloud.py") + " auth list",
		24: filepath.Join(brew, "Cellar/azure-cli/2.68/libexec/bin/python") + " -m azure.cli account show",
		26: filepath.Join(brew, "Cellar/python@3.12/3.12.7/bin/python3.12") + " -Im azure.cli account show",
		25: filepath.Join(home, ".cache/x/google-cloud-sdk/platform/bundledpythonunix/bin/python3") + " " + filepath.Join(home, "google-cloud-sdk/lib/gcloud.py") + " auth list",
	}}
	e.Ops = d
	none := provenance.Result{}
	for _, c := range []struct {
		name, kind, image string
		pid               uint32
		owner             bool
	}{
		{"Homebrew gpg (through its link)", "gpg", filepath.Join(brew, "bin/gpg"), 1, true},
		{"Homebrew kubectl", "kube", filepath.Join(brew, "bin/kubectl"), 2, true},
		{"gcloud from Homebrew's cask, run by Homebrew's python", "gcloud", py, 10, true},
		{"gcloud from its own installer in your home", "gcloud", py, 11, true},
		{"aws from pipx", "aws", filepath.Join(home, ".local/pipx/venvs/awscli/bin/python"), 12, true},
		{"az from Homebrew", "azure", filepath.Join(brew, "Cellar/azure-cli/2.67/libexec/bin/python"), 13, true},
		{"Homebrew gpg on another kind's store", "aws", filepath.Join(brew, "bin/gpg"), 1, false},
		{"Homebrew's ssh, the client, on SSH keys (round 5: at every git push)", "ssh", filepath.Join(brew, "Cellar/openssh/9.9/bin/ssh"), 3, true},
		{"Homebrew's ssh on another kind's store", "git", filepath.Join(brew, "Cellar/openssh/9.9/bin/ssh"), 3, false},
		{"Homebrew's az, its environment's python a link out of the formula (round 5)", "azure", filepath.Join(brew, "Cellar/azure-cli/2.68/libexec/bin/python"), 14, true},
		{"gcloud from Google's own installer, run by the SDK's own python (round 5)", "gcloud", filepath.Join(home, "google-cloud-sdk/platform/bundledpythonunix/bin/python3"), 15, true},
		{"Homebrew's az as the system names it: the real python, started by the formula's link (round 5)", "azure", filepath.Join(brew, "Cellar/python@3.12/3.12.7/bin/python3.12"), 14, true},
		{"Homebrew's python running azure.cli, started by its own path", "azure", filepath.Join(brew, "Cellar/python@3.12/3.12.7/bin/python3.12"), 26, false},
		{"az not isolated (-m without -I: PYTHONPATH could name the module)", "azure", filepath.Join(brew, "Cellar/azure-cli/2.68/libexec/bin/python"), 24, false},
		{"a python of another SDK folder running the home SDK", "gcloud", filepath.Join(home, ".cache/x/google-cloud-sdk/platform/bundledpythonunix/bin/python3"), 25, false},
		{"a gpg in Cellar Homebrew has no record of", "gpg", filepath.Join(brew, "Cellar/fakegpg/1.0/bin/gpg"), 4, false},
		{"a file named gpg in your folders", "gpg", filepath.Join(home, ".cache/x/gpg"), 5, false},
		{"a link from a Cellar-looking folder elsewhere", "gpg", filepath.Join(home, ".cache/y/Cellar/gnupg/2.4.5/bin/gpg"), 6, false},
		{"a gcloud.py in a folder no installer made", "gcloud", py, 20, false},
		{"gcloud asked to print its token (round 5: whom it's for is what started it)", "gcloud", py, 21, true},
		{"azure.cli run by another python", "azure", py, 22, false},
		{"the gcloud SDK run by a python in a drop folder", "gcloud", "/tmp/python3", 23, false},
	} {
		got := e.devOwner(cls, c.kind, c.pid, c.image, none)
		if (got != "") != c.owner {
			t.Errorf("%s: owner %q", c.name, got)
		}
	}

	// The developer day of the re-check, started from an installed app:
	// quiet, nothing held.
	app := anchorApp(t, cls, ops)
	// (Not pid 1: the tests' ABA itself.)
	for _, pid := range []uint32{41, 2, 10} {
		startedBy(ops, pid, app)
	}
	d.cmd[41] = d.cmd[1]
	ops.images[41], ops.images[2], ops.images[10] = filepath.Join(brew, "bin/gpg"), filepath.Join(brew, "bin/kubectl"), py
	ds := devStores(t)
	for i, k := range []struct {
		pid  uint32
		kind string
	}{{41, "gpg"}, {2, "kube"}, {10, "gcloud"}} {
		st, ok := ds[k.kind]
		if !ok {
			continue
		}
		e.HandleRealRead(devRead(st, k.pid, ops.images[k.pid], time.Now().Add(time.Duration(i)*time.Hour)))
	}
	if len(ops.alerts()) != 0 || ops.frozen(41) || ops.frozen(2) || ops.frozen(10) {
		t.Fatalf("a Homebrew developer's day: %s", alertWords(ops.alerts()))
	}
}

// Re-check 3, proved: any script named npm-cli.js (outside /tmp) owned
// .npmrc, and every "python3 -m pip" owned .pypirc. Now: node's own npm by
// real path, pip and twine in their own environment.
func TestRegistryOwnerIsTheInterpretersOwn(t *testing.T) {
	home := pkgDir(t)
	exe := map[string]string{"windows": ".exe"}[runtime.GOOS]
	node := filepath.Join(home, ".nvm/versions/node/v22.11.0/bin/node"+exe)
	npm := filepath.Join(home, ".nvm/versions/node/v22.11.0/lib/node_modules/npm/bin/npm-cli.js")
	if runtime.GOOS == "windows" {
		node = filepath.Join(home, `.nvm\versions\node\v22.11.0\node.exe`)
		npm = filepath.Join(home, `.nvm\versions\node\v22.11.0\node_modules\npm\bin\npm-cli.js`)
	}
	pyDir := filepath.Join(home, ".pyenv/versions/3.12.7/bin")
	py := filepath.Join(pyDir, "python3.12"+exe)
	pkgTree(t, home, rel(t, home, node), rel(t, home, npm), ".cache/x/npm-cli.js", rel(t, home, py),
		"proj/.venv/bin/twine", ".cache/v/bin/twine",
		".cache/q/.nvm/versions/node/v1/bin/node", ".cache/q/.nvm/versions/node/v1/lib/node_modules/npm/bin/npm-cli.js")
	os.WriteFile(filepath.Join(home, "proj/.venv/pyvenv.cfg"), []byte("home = "+pyDir+"\nversion = 3.12.7\n"), 0o644)
	os.WriteFile(filepath.Join(home, ".cache/v/pyvenv.cfg"), []byte("home = /somewhere/else/bin\n"), 0o644)
	// (An environment's python is a link to the python it was made from.)
	pkgLink(t, py, filepath.Join(home, "proj/.venv/bin/python"))
	pkgLink(t, py, filepath.Join(home, ".cache/v/bin/python"))

	e, ops, _ := realLevel(t, config.RealDataStandard)
	e.mu.Lock()
	e.cfg.User.Profile = home // (the node version managers are anchored at a protected person's home)
	cls := e.classifierLocked("")
	e.mu.Unlock()
	fakeNode := filepath.Join(home, ".cache/q/.nvm/versions/node/v1/bin/node")
	venvPy := filepath.Join(home, "proj/.venv/bin/python")
	e.Ops = &devOps{realOps: ops, cmd: map[uint32]string{
		7: fakeNode + " " + filepath.Join(home, ".cache/q/.nvm/versions/node/v1/lib/node_modules/npm/bin/npm-cli.js") + " publish",
		8: venvPy + " " + filepath.Join(home, "proj/.venv/bin/twine") + " upload dist/*",
		9: filepath.Join(home, ".cache/v/bin/python") + " " + filepath.Join(home, ".cache/v/bin/twine") + " upload dist/*",
		1: node + ` "` + npm + `" publish`,
		2: node + " " + filepath.Join(home, ".cache/x/npm-cli.js") + " publish",
		3: py + " -m pip install x",
		4: py + " -m twine upload dist/*",
		5: py + " " + filepath.Join(home, "proj/.venv/bin/twine") + " upload dist/*",
		6: py + " " + filepath.Join(home, ".cache/v/bin/twine") + " upload dist/*",
	}}
	for pid, c := range map[uint32]struct {
		img   string
		owner bool
		what  string
	}{
		1: {node, true, "node's own npm"},
		2: {node, false, "a file named npm-cli.js in your cache"},
		3: {py, false, "python -m pip"},
		4: {py, false, "python -m twine"},
		5: {py, false, "twine in the project's environment, run by a python from outside it (round 5)"},
		6: {py, false, "twine in an environment of another python"},
		7: {fakeNode, false, "a node under a .nvm path that isn't in your home (round 5)"},
		8: {venvPy, runtime.GOOS != "windows", "twine in the project's own environment, by its own python (on Windows the environment's python.exe starts the base one: not covered)"},
		9: {filepath.Join(home, ".cache/v/bin/python"), false, "twine in an environment naming another python"},
	} {
		kind := "pypi"
		if c.img == node || c.img == fakeNode {
			kind = "npm"
		}
		if got := e.devOwner(cls, kind, pid, c.img, provenance.Result{}); (got != "") != c.owner {
			t.Errorf("%s: owner %q", c.what, got)
		}
	}
}

func rel(t *testing.T, base, p string) string {
	t.Helper()
	r, err := filepath.Rel(base, p)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
