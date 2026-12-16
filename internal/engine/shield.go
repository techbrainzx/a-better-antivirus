package engine

import (
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const DomainBlockID = "netshield"

func (e *Engine) BlockedDomain(at time.Time, pid uint32, ct int64, name string) {
	if ct <= 0 || name == "" || pid <= 4 || pid == e.SelfPID || e.Ops.CreateTime(pid) != ct || !e.Ops.UserSession(pid) {
		return
	}
	image, err := e.Ops.ImagePath(pid)
	if err != nil || !filepath.IsAbs(image) || e.ownPID(pid) || !e.touchable(pid, image) || sharedDNSClient(image) || e.isFrozen(pid, ct) {
		return
	}
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	if cls == nil || (!domainBlockPython(image) && (cls.SystemBinary(image) || !cls.UserWritable(image) || classify.ScriptHost(image))) {
		return
	}
	if e.Ops.CreateTime(pid) != ct {
		return
	}
	e.handle(&detect.Access{Time: at, PID: pid, Created: ct, Op: detect.OpDNSBlock, Image: image, Domain: name}, nil)
}

// Skip common shared clients even when a portable copy has no usable
// signature. This is an extra exclusion, never evidence against an app.
func sharedDNSClient(image string) bool {
	name := strings.TrimSuffix(strings.ToLower(filepath.Base(image)), ".exe")
	for _, part := range []string{"browser", "chrome", "chromium", "msedge", "firefox", "safari", "opera", "brave", "vivaldi", "webview", "webkit", "waterfox", "librewolf", "tor-browser", "dns", "resolver", "resolved", "unbound", "svchost", "systemd", "proxy", "vpn", "nslookup", "dig", "host", "curl", "wget"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

// A Python installation can serve many unrelated programs. Only consider a
// concrete local script associated with this process, never a command string,
// an interactive session or the interpreter's signature on its own.
func domainBlockPython(image string) bool {
	return classify.CodeHost(image) && strings.HasPrefix(strings.ToLower(filepath.Base(image)), "python")
}

func domainBlockScript(cls *classify.Classifier, image string, pid uint32) (string, string) {
	if cls.ScriptOf == nil || cls.Hash == nil {
		return "", ""
	}
	path := cls.ScriptOf(pid, image)
	ext := strings.ToLower(filepath.Ext(path))
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || (ext != ".py" && ext != ".pyw") || !cls.UserWritable(path) {
		return "", ""
	}
	return path, cls.Hash(path)
}

func domainBlockEligible(cls *classify.Classifier, image string, pid uint32, sig provenance.Result, v classify.Verdict) bool {
	if v.Tier != config.TierCritical || v.Ignored || v.ByRule || v.Builtin || v.NoStop || v.KeepRunning || v.Host || v.HighAlert || v.Typed || v.Agent != "" || v.Starter != nil || v.ExitedStarter != nil {
		return false
	}
	if sig.Unknown || cls.WebBrowser(image, pid, sig) || cls.ProtectedRunning(pid, image) || sharedDNSClient(image) {
		return false
	}
	if !domainBlockPython(image) && (sig.Valid || cls.SystemBinary(image) || !cls.UserWritable(image) || classify.ScriptHost(image)) {
		return false
	}
	_, trusted := cls.TrapRule(DomainBlockID, image, pid, sig)
	return !trusted
}

func domainBlockActions(configured []config.Action) []config.Action {
	var acts []config.Action
	if config.Has(configured, config.ActionFreeze) || config.Has(configured, config.ActionKill) {
		acts = append(acts, config.ActionFreeze)
	}
	if config.Has(configured, config.ActionBlockProgram) {
		acts = append(acts, config.ActionBlockProgram)
	}
	return acts
}
