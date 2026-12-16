package classify

// Windows' side of installed.go: the facts about an unsigned program in
// Program Files (see judgeInstall).

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// posedNames are the names of Windows' own programs that stealers give
// their copies, besides systemCritical (each kept in System32, or the
// Windows folder for explorer.exe; SysWOW64 has 32-bit copies of some).
var posedNames = set(
	"spoolsv.exe", "taskhostw.exe", "runtimebroker.exe", "wmiprvse.exe", "sppsvc.exe", "conhost.exe", "dllhost.exe",
	"searchindexer.exe", "searchprotocolhost.exe", "taskmgr.exe", "smartscreen.exe", "wuauclt.exe", "lsm.exe", "taskeng.exe",
	"securityhealthservice.exe", "searchhost.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe", "userinit.exe",
)

// posedAs is the Windows program's name image carries outside the folder
// Windows keeps that program in ("" if it doesn't).
func (c *Classifier) posedAs(image string) string {
	name := strings.ToLower(filepath.Base(image))
	if !systemCritical[name] && !posedNames[name] {
		return ""
	}
	dir := filepath.Dir(image)
	w := c.Env.WinDir
	if w == "" {
		return ""
	}
	switch {
	case paths.Same(dir, filepath.Join(w, "System32")), paths.Same(dir, filepath.Join(w, "SysWOW64")):
		return ""
	case name == "explorer.exe" && paths.Same(dir, w):
		return ""
	case name == "msmpeng.exe" && (paths.Under(image, filepath.Join(c.Env.ProgramData, `Microsoft\Windows Defender`)) ||
		paths.Under(image, filepath.Join(c.Env.ProgramFiles, "Windows Defender"))):
		return ""
	}
	return filepath.Base(image)
}

// byInstall judges an unsigned program in Program Files (see the top of
// installed.go): ok true when it lost the gentle treatment, with the
// critical verdict.
func (c *Classifier) byInstall(image, name string, pid uint32, sig *provenance.Result, sigNote string) (Verdict, bool) {
	if c.Env.ProgramFiles != "" && paths.Under(image, filepath.Join(c.Env.ProgramFiles, "WindowsApps")) {
		return Verdict{}, false // (only Windows' app installer writes there; its packages vouch for their files)
	}
	f := c.installFacts(image, pid)
	m, why, bad := judgeInstall(f, timeNow())
	if !bad {
		return Verdict{}, false
	}
	return installedVerdict(m, why, sigNote), true
}

// UntrustedInstall reports whether image (running as pid) is an unsigned
// program in Program Files that lost the gentle treatment (see
// installed.go): the engine judges such a one in the open even when it
// runs as a service.
func (c *Classifier) UntrustedInstall(image string, pid uint32) bool {
	if image == "" || c.Verify == nil || c.Env.locate(image, pid) != locProgramFiles {
		return false
	}
	sig := c.Verify(image)
	if sig.Valid || sig.NotItsDoing() {
		return false
	}
	_, ok := c.byInstall(image, strings.ToLower(filepath.Base(image)), pid, &sig, "")
	return ok
}

// installFacts gathers what's known about the unsigned program image in
// Program Files.
func (c *Classifier) installFacts(image string, pid uint32) installFacts {
	dir := filepath.Dir(image)
	f := installFacts{Folder: dir, Posed: c.posedAs(image)}
	if c.Born != nil {
		// (No later than ABA first saw this very file run: floor.go.)
		f.Born = Arrival(image, provenance.Result{}, c.Born(image))
	} else {
		f.Ageless = true
	}
	if f.Posed != "" {
		return f
	}
	starter, installer := c.installStarter(pid)
	// The copy a stealer with administrator rights puts there arrived
	// lately. A program installed long ago (7-Zip, which isn't signed)
	// started by one of yours stays as it was: reading an app's data for a
	// program nobody vouches for is judged by that program (byProxy), your
	// own files handed to it by your own tool are a warning.
	established := !f.Born.IsZero() && timeNow().Sub(f.Born) >= installAge
	if starter != nil && !established {
		f.Starter = filepath.Base(starter.Image)
		f.StarterExited = starter.Exited
		if f.StarterWhere = kindOfWhere(starter.Image, '\\'); f.StarterWhere == "" {
			f.StarterWhere = filepath.Dir(starter.Image)
		}
		return f
	}
	product, sibs := c.siblingFacts(image)
	owner, ownFolder, newcomer := settleFolder(f.Born, product, sibs)
	if f.Owner = owner; owner != "" {
		return f
	}
	switch {
	case !newcomer && c.Registered != nil && c.Registered(dir) != "":
		f.Vouched = "registered by " + c.Registered(dir)
	case installer != "":
		f.Vouched = "started by " + installer
	case ownFolder:
		f.Vouched = "an update in its own product's folder"
	}
	return f
}

// installStarter walks what started pid (past Windows' consoles and shells,
// package managers' shims and signed runtimes, as the launcher rule does):
// the first program that isn't one of those either vouches for it or
// doesn't. starter is that program when nobody vouches for it (unsigned,
// or a signature that doesn't check out, in a folder you can write to;
// not one of your rules trusts it). installer names it when it's a signed
// program not of Windows' own, or Windows Installer: what an installer
// that starts the program it put in place looks like.
func (c *Classifier) installStarter(pid uint32) (starter *procinfo.Ancestor, installer string) {
	if c.Ancestors == nil || c.Verify == nil || pid == 0 {
		return nil, ""
	}
	through := 0
	for _, a := range c.Ancestors(pid) {
		if a.Image == "" || !strings.Contains(a.Image, `\`) || procinfo.ReportOnly(a) {
			// (can't see it; or only the record's start reports say it
			// started this one: it neither vouches nor is blamed)
			return nil, ""
		}
		n := strings.ToLower(filepath.Base(a.Image))
		loc := c.Env.locate(a.Image, a.PID)
		if between, _ := c.passesOn(a.Image, n, loc); between {
			if through++; through > maxGoBetweens {
				return nil, ""
			}
			continue
		}
		sig := c.Verify(a.Image)
		switch {
		case sig.Valid && n == "msiexec.exe" && loc == locSystem:
			return nil, "Windows Installer"
		case sig.Valid && !osVendor(sig.Signer):
			return nil, filepath.Base(a.Image) + " (" + sig.Signer + ")"
		case sig.Valid, loc != locUserWritable, sig.NotItsDoing() && !a.Exited:
			return nil, ""
		}
		apid := a.PID
		if a.Exited {
			apid = 0
		}
		for _, r := range c.Ignore {
			if c.ruleMatches(r, a.Image, apid, "", sig.Signer, true) {
				return nil, "" // you trust the program that started it
			}
		}
		a := a
		return &a, ""
	}
	return nil, ""
}

// siblingFacts gathers the facts about the other programs and libraries in
// image's folder (see settleFolder).
func (c *Classifier) siblingFacts(image string) (product string, out []siblingFact) {
	if c.Siblings == nil || c.Born == nil {
		return "", nil
	}
	if c.Product != nil {
		product = strings.TrimSpace(c.Product(image))
	}
	dir := filepath.Dir(image)
	for _, s := range c.Siblings(dir) {
		if len(out) >= siblingMax {
			break
		}
		ext := strings.ToLower(filepath.Ext(s))
		if ext != ".exe" && ext != ".dll" || strings.EqualFold(filepath.Base(s), filepath.Base(image)) {
			continue
		}
		p := filepath.Join(dir, filepath.Base(s))
		f := siblingFact{Name: filepath.Base(s), Born: c.Born(p), Exe: ext == ".exe"}
		if c.Product != nil {
			f.Product = strings.TrimSpace(c.Product(p))
		}
		if f.Exe {
			sig := c.Verify(p)
			f.Valid, f.Signer = sig.Valid, sig.Signer
		}
		out = append(out, f)
	}
	return product, out
}

// ArrivedLongAgo: Windows' rule asks the engine when a file arrived (the
// Born probe), which other packages' tests fake themselves. Nothing to do.
func ArrivedLongAgo(paths ...string) (undo func()) { return func() {} }
