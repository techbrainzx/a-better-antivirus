package netguard

// On Windows the network is cut with the Windows Filtering Platform (the same
// engine Windows Firewall and enterprise EDR "isolate device" use).

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tailscale/wf"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
	"golang.org/x/sys/windows"
)

var (
	providerID = wf.ProviderID{Data1: 0x7a3c2f1e, Data2: 0x5b1d, Data3: 0x4c8e, Data4: [8]byte{0x9f, 0x2a, 0x46, 0xb1, 0xd0, 0xc3, 0xe9, 0xa1}}
	sublayerID = wf.SublayerID{Data1: 0x7a3c2f1e, Data2: 0x5b1d, Data3: 0x4c8e, Data4: [8]byte{0x9f, 0x2a, 0x46, 0xb1, 0xd0, 0xc3, 0xe9, 0xa2}}
)

var (
	connectLayers = []wf.LayerID{wf.LayerALEAuthConnectV4, wf.LayerALEAuthConnectV6}
	acceptLayers  = []wf.LayerID{wf.LayerALEAuthRecvAcceptV4, wf.LayerALEAuthRecvAcceptV6}
	allLayers     = append(append([]wf.LayerID{}, connectLayers...), acceptLayers...)
)

// Weights inside our sublayer: the highest matching rule wins.
const (
	wBlockAll     = 0
	wBlockProgram = 5
	wPermitLoop   = 10
	wPermitSelf   = 20
)

func ruleID(parts ...string) wf.RuleID {
	h := sha1.Sum([]byte("aba/" + strings.Join(parts, "/")))
	return wf.RuleID{
		Data1: uint32(h[0])<<24 | uint32(h[1])<<16 | uint32(h[2])<<8 | uint32(h[3]),
		Data2: uint16(h[4])<<8 | uint16(h[5]),
		Data3: (uint16(h[6])<<8|uint16(h[7]))&0x0fff | 0x5000, // name-based GUID
		Data4: [8]byte{h[8]&0x3f | 0x80, h[9], h[10], h[11], h[12], h[13], h[14], h[15]},
	}
}

func open() (*wf.Session, error) {
	s, err := wf.New(&wf.Options{Name: "A Better Antivirus", Description: "A Better Antivirus network response"})
	if err != nil {
		return nil, fmt.Errorf("open Windows Filtering Platform: %w", err)
	}
	if err := ensureBase(s); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func ensureBase(s *wf.Session) error {
	provs, err := s.Providers()
	if err != nil {
		return err
	}
	has := false
	for _, p := range provs {
		has = has || p.ID == providerID
	}
	if !has {
		if err := s.AddProvider(&wf.Provider{ID: providerID, Name: "A Better Antivirus", Description: "A Better Antivirus bait response", Persistent: true}); err != nil {
			return fmt.Errorf("add WFP provider: %w", err)
		}
	}
	subs, err := s.Sublayers(providerID)
	if err != nil {
		return err
	}
	for _, sl := range subs {
		if sl.ID == sublayerID {
			return nil
		}
	}
	if err := s.AddSublayer(&wf.Sublayer{ID: sublayerID, Name: "A Better Antivirus", Description: "A Better Antivirus bait response", Persistent: true, Provider: providerID, Weight: 0xffff}); err != nil {
		return fmt.Errorf("add WFP sublayer: %w", err)
	}
	return nil
}

func addRules(s *wf.Session, rules []*wf.Rule) error {
	for _, r := range rules {
		r.Sublayer, r.Provider, r.Persistent = sublayerID, providerID, true
		if err := s.AddRule(r); err != nil && !alreadyExists(err) {
			return fmt.Errorf("add rule %q: %w", r.Name, err)
		}
	}
	return nil
}

func alreadyExists(err error) bool {
	var en syscall.Errno
	const fwpEAlreadyExists = 0x80320009
	return errors.As(err, &en) && uint32(en) == fwpEAlreadyExists
}

func deleteRules(s *wf.Session, ids []wf.RuleID) {
	for _, id := range ids {
		s.DeleteRule(id) // not-found is fine
	}
}

func isolationRuleIDs() []wf.RuleID {
	var ids []wf.RuleID
	for _, l := range allLayers {
		ids = append(ids, ruleID("isolate", l.String(), "block"), ruleID("isolate", l.String(), "loopback"), ruleID("isolate", l.String(), "self"))
	}
	return ids
}

// self is ABA's own app ID, learnt once (PrepareSelf, at the service's
// start): cutting the network must never depend on looking at a file in
// that moment (a stuck look, or every look under way: see safefile).
var self struct {
	sync.Mutex
	exe, appID string
}

// PrepareSelf learns selfExe's app ID (ABA's own program, so its alerts
// still get out once the PC is cut off). ABA's own install path is the
// administrator's choice, not a caught program's, so it's asked the plain
// way, links and all (Program Files moved to another drive by a junction
// is still Program Files), not through safefile.
func PrepareSelf(selfExe string) error {
	id, err := plainAppID(selfExe)
	if err != nil {
		return err
	}
	self.Lock()
	self.exe, self.appID = selfExe, id
	self.Unlock()
	return nil
}

func selfAppID(selfExe string) (string, error) {
	self.Lock()
	exe, id := self.exe, self.appID
	self.Unlock()
	if id != "" && exe == selfExe {
		return id, nil
	}
	if err := PrepareSelf(selfExe); err != nil {
		return "", err
	}
	return selfAppID(selfExe)
}

func Isolate(selfExe string) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	appID, idErr := selfAppID(selfExe)
	lastSelfErr.Store(&idErr)
	// Permits go in before the blocks so ABA itself is never cut off, even briefly.
	var permits, blocks []*wf.Rule
	for _, l := range allLayers {
		permits = append(permits,
			&wf.Rule{ID: ruleID("isolate", l.String(), "loopback"), Name: "ABA: isolate (allow loopback)", Layer: l, Weight: wPermitLoop, Action: wf.ActionPermit,
				Conditions: []*wf.Match{{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: wf.ConditionFlagIsLoopback}}})
		if idErr == nil {
			permits = append(permits,
				&wf.Rule{ID: ruleID("isolate", l.String(), "self"), Name: "ABA: isolate (allow ABA alerts)", Layer: l, Weight: wPermitSelf, Action: wf.ActionPermit,
					Conditions: []*wf.Match{{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID}}})
		}
		blocks = append(blocks,
			&wf.Rule{ID: ruleID("isolate", l.String(), "block"), Name: "ABA: isolate (block all)", Layer: l, Weight: wBlockAll, Action: wf.ActionBlock})
	}
	return addRules(s, append(permits, blocks...))
}

var lastSelfErr atomic.Pointer[error]

// SelfPermitted says why the last Isolate couldn't let ABA's own alerts
// out (nil: it could).
func SelfPermitted() error {
	if e := lastSelfErr.Load(); e != nil {
		return *e
	}
	return nil
}

// Unisolate removes isolation.
func Unisolate() error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	deleteRules(s, isolationRuleIDs())
	return nil
}

func programRuleIDs(path string) []wf.RuleID {
	var ids []wf.RuleID
	for _, l := range allLayers {
		ids = append(ids, ruleID("block", paths.Key(path), l.String()))
	}
	return ids
}

// BlockProgram blocks all network traffic of one executable.
func BlockProgram(path string) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	appID, err := appIDFor(path)
	if err != nil {
		return fmt.Errorf("app id for %s: %w", path, err)
	}
	var rules []*wf.Rule
	for i, l := range allLayers {
		rules = append(rules, &wf.Rule{ID: programRuleIDs(path)[i], Name: "ABA: block " + path, Layer: l, Weight: wBlockProgram, Action: wf.ActionBlock,
			Conditions: []*wf.Match{{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID}}})
	}
	if err := addRules(s, rules); err != nil {
		return err
	}
	// The rules above are weighed as a connection is made: what it has open
	// already is closed on its own.
	for _, f := range procinfo.Flows(procinfo.RunningImage(path)) {
		rules = flowRules(f)
		addRules(s, rules)
	}
	return nil
}

func offlineRuleIDs(path string) []wf.RuleID {
	var ids []wf.RuleID
	for _, l := range allLayers {
		ids = append(ids, ruleID("offline", paths.Key(path), l.String()))
	}
	return ids
}

// BlockOffline keeps one program from a folder marked untrusted offline
// (package untrusted): every connection it makes or takes, except those
// that stay on this PC (loopback: a game's own local helpers keep
// working). It's a filter on its file, in place before it ever runs, so
// not one packet gets out. Its rules are its own: a catch's block of the
// same file (BlockProgram) and this one come and go separately.
func BlockOffline(path string) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	appID, err := appIDFor(path)
	if err != nil {
		return fmt.Errorf("app id for %s: %w", path, err)
	}
	ids := offlineRuleIDs(path)
	var rules []*wf.Rule
	for i, l := range allLayers {
		rules = append(rules, &wf.Rule{ID: ids[i], Name: "ABA: keep offline " + path, Layer: l, Weight: wBlockProgram, Action: wf.ActionBlock,
			Conditions: []*wf.Match{
				{Field: wf.FieldALEAppID, Op: wf.MatchTypeEqual, Value: appID},
				{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback},
			}})
	}
	return addRules(s, rules)
}

// UnblockOffline lets a program BlockOffline kept offline back online.
func UnblockOffline(path string) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	deleteRules(s, offlineRuleIDs(path))
	return nil
}

// markRuleIDs are the rules of BlockMark(value).
func markRuleIDs(value string) []wf.RuleID {
	var ids []wf.RuleID
	for _, l := range allLayers {
		ids = append(ids, ruleID("offline-mark", strings.ToLower(value), l.String()))
	}
	return ids
}

// markSD is who the rules of BlockMark(value) are for: a process whose
// token carries ABA's offline mark (procinfo.MarkOffline) with value.
func markSD(value string) (*windows.SECURITY_DESCRIPTOR, error) {
	for _, r := range value {
		if !('a' <= r && r <= 'z' || '0' <= r && r <= '9') {
			return nil, fmt.Errorf("bad mark %q", value)
		}
	}
	sd, err := windows.SecurityDescriptorFromString(`O:SYG:SYD:(XA;;CC;;;WD;(` + procinfo.OfflineMark + ` == "` + value + `"))`)
	if err != nil {
		return nil, err
	}
	// (The filter library makes its own self-relative copy from an
	// absolute one.)
	return sd.ToAbsolute()
}

// BlockMark keeps every process whose token carries ABA's offline mark
// with value offline: every connection it makes or takes, except those
// that stay on this PC. The mark goes on a program from a folder marked
// untrusted, and Windows copies it into whatever that program starts as
// it creates it, so a system tool it runs (curl, PowerShell) has no
// internet from its first instant, while everyone else's copy of the same
// tool is left alone (the filter goes by token, not by file).
func BlockMark(value string) error {
	sd, err := markSD(value)
	if err != nil {
		return err
	}
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	ids := markRuleIDs(value)
	var rules []*wf.Rule
	for i, l := range allLayers {
		rules = append(rules, &wf.Rule{ID: ids[i], Name: "ABA: keep offline what a program from an untrusted folder starts", Layer: l, Weight: wBlockProgram, Action: wf.ActionBlock,
			Conditions: []*wf.Match{
				{Field: wf.FieldALEUserID, Op: wf.MatchTypeEqual, Value: sd},
				{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsNoneSet, Value: wf.ConditionFlagIsLoopback},
			}})
	}
	return addRules(s, rules)
}

// UnblockMark lets the processes BlockMark(value) kept offline back online.
func UnblockMark(value string) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	deleteRules(s, markRuleIDs(value))
	return nil
}

// OfflineUpFront reports whether programs kept offline are blocked before
// they send anything on this system (a filter on each program's file).
func OfflineUpFront() bool { return true }

// KeepOffline: on Windows each program is kept offline by its file
// (BlockOffline); nothing is kept for the folders themselves.
func KeepOffline(folders []string) error { return nil }

// CutProcesses is for a catch of a program the whole PC shares
// (powershell.exe, cmd.exe, curl.exe): the Filtering Platform goes by
// program file, not process, so a program rule would cut off every copy of
// it, yours too. The processes caught are frozen, which stops them sending
// anything new; the connections they had open are closed (closeFlows), so
// what was already on its way stops too.
func CutProcesses(pids []uint32) (bool, error) {
	if len(pids) == 0 {
		return false, nil
	}
	return true, CutCaught(pids)
}

// flowRule names the rules that close one connection a caught process had
// open (closeFlows); their description is the connection (flowKey).
const flowRule = "ABA: close a connection a caught program had open"

// flowKey says which connection a rule closes.
func flowKey(f procinfo.Flow) string {
	if f.UDP {
		return "udp " + f.Local.String()
	}
	return "tcp " + f.Local.String() + " > " + f.Remote.String()
}

// closeFlows closes the connections the processes pids have open right now.
// A program rule (BlockProgram) is weighed when a connection is made: one
// that was open before it, and what the program had already handed to
// Windows to send, would go on. Each connection gets rules of its own, at
// the layers every packet passes (not only a connection's first): nothing
// more of it goes out or comes in. The rules go once the connection is gone
// (Tidy).
func closeFlows(pids []uint32) error {
	flows := procinfo.Flows(pids)
	if len(flows) == 0 {
		return nil
	}
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	var rules []*wf.Rule
	for _, f := range flows {
		rules = append(rules, flowRules(f)...)
	}
	return addRules(s, rules)
}

func flowRules(f procinfo.Flow) []*wf.Rule {
	layers := []wf.LayerID{wf.LayerOutboundTransportV4, wf.LayerInboundTransportV4}
	if !f.Local.Addr().Unmap().Is4() {
		layers = []wf.LayerID{wf.LayerOutboundTransportV6, wf.LayerInboundTransportV6}
	}
	proto := wf.IPProtoTCP
	if f.UDP {
		proto = wf.IPProtoUDP
	}
	conds := []*wf.Match{
		{Field: wf.FieldIPProtocol, Op: wf.MatchTypeEqual, Value: proto},
		{Field: wf.FieldIPLocalPort, Op: wf.MatchTypeEqual, Value: f.Local.Port()},
	}
	if !f.UDP {
		conds = append(conds,
			&wf.Match{Field: wf.FieldIPRemoteAddress, Op: wf.MatchTypeEqual, Value: f.Remote.Addr().Unmap()},
			&wf.Match{Field: wf.FieldIPRemotePort, Op: wf.MatchTypeEqual, Value: f.Remote.Port()})
	}
	key := flowKey(f)
	var out []*wf.Rule
	for _, l := range layers {
		out = append(out, &wf.Rule{ID: ruleID("flow", key, l.String()), Name: flowRule, Description: key,
			Layer: l, Weight: wBlockProgram, Action: wf.ActionBlock, Conditions: conds})
	}
	return out
}

// Tidy removes the rules of connections that are gone (closeFlows): a
// caught program that ended, or was let go and closed them.
func Tidy() error {
	s, err := wf.New(&wf.Options{Name: "ABA tidy"})
	if err != nil {
		return err
	}
	defer s.Close()
	rules, err := s.Rules()
	if err != nil {
		return err
	}
	var mine []*wf.Rule
	for _, r := range rules {
		if r.Provider == providerID && r.Name == flowRule {
			mine = append(mine, r)
		}
	}
	if len(mine) == 0 {
		return nil
	}
	open := map[string]bool{}
	for _, f := range procinfo.AllFlows() {
		open[flowKey(f)] = true
	}
	for _, r := range mine {
		if !open[r.Description] {
			s.DeleteRule(r.ID)
		}
	}
	return nil
}

// UnblockProgram removes a program block.
func UnblockProgram(path string) error {
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	deleteRules(s, programRuleIDs(path))
	return nil
}

func GetStatus() (st Status, err error) {
	// Enumerating every filter on the system parses third-party rules too;
	// never let an unexpected one crash the caller.
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("reading firewall rules: %v", r)
		}
	}()
	s, err := wf.New(&wf.Options{Name: "ABA status"})
	if err != nil {
		return Status{}, err
	}
	defer s.Close()
	rules, err := s.Rules()
	if err != nil {
		return Status{}, err
	}
	iso := map[wf.RuleID]bool{}
	for _, id := range isolationRuleIDs() {
		iso[id] = true
	}
	for _, r := range rules {
		if r.Provider != providerID {
			continue
		}
		st.Rules++
		if iso[r.ID] && r.Action == wf.ActionBlock {
			st.Isolated = true
		}
	}
	return st, nil
}

// RemoveAll deletes every ABA rule, the sublayer and the provider (uninstall).
func RemoveAll() error {
	s, err := wf.New(&wf.Options{Name: "ABA uninstall"})
	if err != nil {
		return err
	}
	defer s.Close()
	rules, err := s.Rules()
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Provider == providerID {
			s.DeleteRule(r.ID)
		}
	}
	s.DeleteSublayer(sublayerID)
	s.DeleteProvider(providerID)
	return nil
}

// ---- Fallback: disable adapters ----

// DisableAdapters turns off every enabled network adapter and returns their names.
func DisableAdapters() ([]string, error) {
	out, err := powershell(`Get-NetAdapter | Where-Object Status -ne 'Disabled' | ForEach-Object { $_.Name }`)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, n := range strings.Split(strings.TrimSpace(out), "\n") {
		if n = strings.TrimSpace(n); n != "" {
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	_, err = powershell(`Get-NetAdapter | Where-Object Status -ne 'Disabled' | Disable-NetAdapter -Confirm:$false`)
	return names, err
}

// EnableAdapters turns the named adapters back on.
func EnableAdapters(names []string) error {
	var firstErr error
	for _, n := range names {
		q := strings.ReplaceAll(n, "'", "''")
		if _, err := powershell("Enable-NetAdapter -Name '" + q + "' -Confirm:$false"); err != nil && firstErr == nil {
			firstErr = fmt.Errorf("%s: %w", n, err)
		}
	}
	return firstErr
}

func powershell(script string) (string, error) {
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	b, err := cmd.CombinedOutput()
	if err != nil {
		return string(b), fmt.Errorf("%v: %s", err, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

// volumeNameNT asks GetFinalPathNameByHandle for the kernel's name of the
// volume (\device\harddiskvolume3) instead of a drive letter.
const volumeNameNT = 0x2

// appIDFor returns WFP's application ID for an executable: the program's
// full path as the kernel names it (\device\harddiskvolume3\users\...),
// in lower case. That is the name WFP gives a program when it connects, and
// what a rule's app ID condition is compared with, byte for byte.
//
// Windows has a helper that makes this name, but ABA makes it itself, from
// the file's final path (GetFinalPathNameByHandle). The helper is the call
// EDR-blinding tools such as EDRSilencer are built around, and antivirus
// heuristics flag a program that uses it next to the rest of WFP as one of
// them (Kaspersky did, on ABA 0.10.0). The result is the same name: the
// netguard tests compare the two on every Windows test run. The final path
// also follows 8.3 short names (C:\Users\RUNNER~1\...) to the file
// itself, which is what the running program's name is. (The kernel's name
// for a running program has no link in it, so the safe open that refuses
// links refuses nothing real.)
//
// A program on another computer (a UNC or WebDAV path) isn't opened at all
// (Windows would sign in there as this computer): its name is the network
// redirector's, \device\mup\server\share\..., which is what Windows'
// helper makes of it too.
func appIDFor(exe string) (string, error) {
	if id, ok := networkAppID(exe); ok {
		return id, nil
	}
	// The caught program's own file, named by Windows: opened the safe way
	// (safefile: a local drive, no link followed, attributes only) and not
	// for longer than a moment.
	type res struct {
		name string
		err  error
	}
	r, skip := safefile.BoundedWhy(3*time.Second, func() res {
		n, err := safefile.FinalPath(exe)
		return res{n, err}
	})
	switch {
	case skip == safefile.SkipBusy:
		// Every look is taken (files that never answer): the name is made
		// from the path alone, so the program is still cut off.
		if id, ok := driveAppID(exe); ok {
			return id, nil
		}
		return "", errors.New("finding the program's name: " + safefile.SkipBusy)
	case skip != "":
		return "", errors.New("finding the program's name took too long")
	case r.err != nil:
		return "", r.err
	}
	return strings.ToLower(r.name), nil
}

// networkAppID is the app ID of a program on another computer, made from
// its path alone (ok false: it isn't one). \\server\share\x.exe and
// \\?\UNC\server\share\x.exe are \device\mup\server\share\x.exe; a
// WebDAV path keeps its server part as it is (\\host@SSL\DavWWWRoot\...).
func networkAppID(exe string) (string, bool) {
	if !safefile.Remote(exe) {
		return "", false
	}
	l := strings.ToLower(strings.ReplaceAll(exe, "/", `\`))
	for _, prefix := range []string{`\\?\unc\`, `\??\unc\`, `\device\mup\`, `\\`} {
		if strings.HasPrefix(l, prefix) {
			rest := l[len(prefix):]
			if rest == "" || strings.HasPrefix(rest, `\`) {
				return "", false
			}
			return `\device\mup\` + rest, true
		}
	}
	return "", false
}

// driveAppID is the app ID made from exe's path alone, nothing opened: its
// drive's kernel name (QueryDosDevice) and the rest as written, in lower
// case. Only when no look can be had: a path with a link or an 8.3 short
// name in it gives a name WFP won't match (the kernel's name for a running
// program has neither, as a rule).
func driveAppID(exe string) (string, bool) {
	if len(exe) < 4 || exe[1] != ':' || exe[2] != '\\' {
		return "", false
	}
	drive, err := windows.UTF16PtrFromString(exe[:2])
	if err != nil {
		return "", false
	}
	buf := make([]uint16, 1024)
	if n, err := windows.QueryDosDevice(drive, &buf[0], uint32(len(buf))); err != nil || n == 0 {
		return "", false
	}
	dev := windows.UTF16ToString(buf)
	if !strings.HasPrefix(strings.ToLower(dev), `\device\`) {
		return "", false // (a SUBST drive: \??\C:\somewhere)
	}
	return strings.ToLower(dev + exe[2:]), true
}

// plainAppID is appIDFor by the plain route (links followed): only for
// ABA's own program (see PrepareSelf).
func plainAppID(exe string) (string, error) {
	p, err := windows.UTF16PtrFromString(paths.Long(exe))
	if err != nil {
		return "", err
	}
	// Opened only to ask its name: no read, no write, and never in the way
	// of anyone else's use of it.
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return "", err
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, 512)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), volumeNameNT)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return strings.ToLower(windows.UTF16ToString(buf[:n])), nil
		}
		buf = make([]uint16, n+1)
	}
}

// caughtRuleIDs are the rules of CutCaught.
func caughtRuleIDs() []wf.RuleID {
	var ids []wf.RuleID
	for _, l := range allLayers {
		ids = append(ids, ruleID("caught-mark", l.String()))
	}
	return ids
}

var caughtRulesIn atomic.Bool

// CutCaught cuts the internet of the processes pids, the moment a catch
// freezes them, by process, not by file: each one's token gets the caught
// mark (procinfo.MarkCaught) and one filter blocks every connection made or
// taken with a token that carries it, this PC's own (loopback) too. What
// they start carries the mark from its first instant. The connections they
// had open are closed (closeFlows), so what was on its way stops too. It
// says what it couldn't do.
func CutCaught(pids []uint32) error {
	if len(pids) == 0 {
		return nil
	}
	var errs []string
	if !caughtRulesIn.Load() {
		if err := addCaughtRules(); err != nil {
			errs = append(errs, err.Error())
		} else {
			caughtRulesIn.Store(true)
		}
	}
	marked := 0
	for _, p := range pids {
		if err := procinfo.MarkCaught(p); err != nil {
			errs = append(errs, fmt.Sprintf("pid %d: %v", p, err))
		} else if procinfo.Caught(p) { // (read back: it's on its token)
			marked++
		}
	}
	if err := closeFlows(pids); err != nil {
		errs = append(errs, "closing the connections it had open: "+err.Error())
	}
	if len(errs) > 0 {
		return fmt.Errorf("cut %d of %d: %s", marked, len(pids), strings.Join(errs, "; "))
	}
	return nil
}

func addCaughtRules() error {
	sd, err := windows.SecurityDescriptorFromString(`O:SYG:SYD:(XA;;CC;;;WD;(` + procinfo.CaughtMark + ` == "1"))`)
	if err != nil {
		return err
	}
	abs, err := sd.ToAbsolute()
	if err != nil {
		return err
	}
	s, err := open()
	if err != nil {
		return err
	}
	defer s.Close()
	ids := caughtRuleIDs()
	var rules []*wf.Rule
	for i, l := range allLayers {
		rules = append(rules, &wf.Rule{ID: ids[i], Name: "ABA: cut off a caught program", Layer: l, Weight: wBlockProgram, Action: wf.ActionBlock,
			Conditions: []*wf.Match{{Field: wf.FieldALEUserID, Op: wf.MatchTypeEqual, Value: abs}}})
	}
	return addRules(s, rules)
}

// UncutCaught gives the processes pids their internet back (a catch let
// go): the caught mark comes off their tokens.
func UncutCaught(pids []uint32) {
	for _, p := range pids {
		procinfo.UnmarkCaught(p)
	}
}

// IsCut reports whether the program at path is on a record of programs cut
// off the network by their file: none is kept here (a Mac cuts only the
// running processes; Windows' cut is a firewall rule "Not mine" can see).
func IsCut(path string) bool { return false }
