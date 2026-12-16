package engine

// ABA's own look at the person's trusted certificates (trustread.go):
// launchctl asuser → sudo → /usr/bin/security dump-trust-settings, which
// goes through the login keychain. Only exactly that, for the login
// keychain only. Nothing here runs a tool or reads a keychain.

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const (
	trustSudoPID = 424701
	trustSecPID  = 424702
)

// trustChain: the service registered sudo (trustSudoPID), which started
// pid running image with the command line cmd.
func trustChain(t *testing.T, ops *realOps, e *Engine, pid uint32, image, cmd string) {
	t.Helper()
	apple := provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
	ops.sigs["/usr/bin/sudo"], ops.sigs["/bin/launchctl"] = apple, apple
	if _, ok := ops.sigs[image]; !ok && (image == "/usr/bin/security" || image == "/bin/cat") {
		ops.sigs[image] = apple
	}
	ops.images[trustSudoPID], ops.images[pid] = "/usr/bin/sudo", image
	if ops.parents == nil {
		ops.parents = map[uint32][]procinfo.Ancestor{}
	}
	ops.parents[pid] = []procinfo.Ancestor{{PID: trustSudoPID, Image: "/usr/bin/sudo", CreateTime: ops.CreateTime(trustSudoPID)}}
	if ops.cmds == nil {
		ops.cmds = map[uint32]string{}
	}
	ops.cmds[pid] = cmd
	e.RegisterTrustRead(trustSudoPID, ops.CreateTime(trustSudoPID))
}

func TestABAsOwnTrustSettingsLookIsNeverJudged(t *testing.T) {
	e, ops, _ := realLevel(t, "standard")
	trustChain(t, ops, e, trustSecPID, "/usr/bin/security", "/usr/bin/security dump-trust-settings")
	for i := 0; i < 5; i++ { // (every 15 minutes, all day)
		e.HandleRealRead(keychainRead(t, trustSecPID, "/usr/bin/security"))
	}
	if len(ops.alerts()) != 0 || ops.frozen(trustSecPID) {
		t.Fatalf("ABA's own trust-settings look judged: %s", alertWords(ops.alerts()))
	}
}

// Anything else is judged as before: another program under that sudo,
// security asked for something else, security whose running code isn't
// Apple's, a chain the service didn't start, and the same security
// reading any other store.
func TestOnlyThatChainAndOnlyTheKeychain(t *testing.T) {
	for name, c := range map[string]struct {
		image, cmd string
		unsigned   bool
		notReg     bool
	}{
		"another program under it": {image: downloaded(), cmd: downloaded()},
		"cat under it":             {image: "/bin/cat", cmd: "cat /Users/bob/Library/Keychains/login.keychain-db"},
		"security dumping keys":    {image: "/usr/bin/security", cmd: "/usr/bin/security dump-keychain -d"},
		"security, other code":     {image: "/usr/bin/security", cmd: "/usr/bin/security dump-trust-settings", unsigned: true},
		"not ABA's chain":          {image: "/usr/bin/security", cmd: "/usr/bin/security dump-trust-settings", notReg: true},
	} {
		e, ops, _ := realLevel(t, "standard")
		if c.unsigned {
			ops.sigs[c.image] = provenance.Result{Signed: true, Error: "ad-hoc signature (no developer)"}
		}
		trustChain(t, ops, e, trustSecPID, c.image, c.cmd)
		if c.notReg {
			e.trustRd.procs = nil
		}
		e.HandleRealRead(keychainRead(t, trustSecPID, c.image))
		if len(ops.alerts()) == 0 && !ops.frozen(trustSecPID) {
			t.Errorf("%s: read the login keychain and nothing was said", name)
		}
	}
	// ABA's own chain reading anything but the login keychain: judged.
	e, ops, _ := realLevel(t, "standard")
	trustChain(t, ops, e, trustSecPID, "/usr/bin/security", "/usr/bin/security dump-trust-settings")
	e.HandleRealRead(chromeRead(t, trustSecPID, "/usr/bin/security"))
	if len(ops.alerts()) == 0 && !ops.frozen(trustSecPID) {
		t.Error("ABA's trust-settings chain read Chrome's logins and nothing was said")
	}
}

// Re-check of the final candidate on the Mac, row 1: the whole Mac's look
// (`security dump-trust-settings -d`, started by the service itself and
// registered as it is) went through the login keychain and was "noted
// (warn)". Now never judged; not registered, or asked for anything else,
// it's judged as before.
func TestABAsWholeMacTrustLookIsNeverJudged(t *testing.T) {
	setup := func(cmd string, register bool) (*Engine, *realOps) {
		e, ops, _ := realLevel(t, "standard")
		ops.sigs["/usr/bin/security"] = provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
		ops.images[trustSecPID] = "/usr/bin/security"
		if ops.parents == nil {
			ops.parents = map[uint32][]procinfo.Ancestor{}
		}
		svc := "/Library/Application Support/File Access Monitor/File Access Monitor.app/Contents/MacOS/famsvc"
		ops.parents[trustSecPID] = []procinfo.Ancestor{{PID: 726, Image: svc, CreateTime: ops.CreateTime(726)}}
		if ops.cmds == nil {
			ops.cmds = map[uint32]string{}
		}
		ops.cmds[trustSecPID] = cmd
		if register {
			e.RegisterTrustRead(trustSecPID, ops.CreateTime(trustSecPID))
		}
		return e, ops
	}
	e, ops := setup("/usr/bin/security dump-trust-settings -d", true)
	for i := 0; i < 3; i++ {
		e.HandleRealRead(keychainRead(t, trustSecPID, "/usr/bin/security"))
	}
	if len(ops.alerts()) != 0 || ops.frozen(trustSecPID) {
		t.Fatalf("ABA's whole-Mac trust-settings look judged: %s", alertWords(ops.alerts()))
	}
	for name, c := range map[string]struct {
		cmd      string
		register bool
	}{
		"not registered":        {"/usr/bin/security dump-trust-settings -d", false},
		"registered, dump keys": {"/usr/bin/security dump-keychain -d", true},
	} {
		e, ops := setup(c.cmd, c.register)
		e.HandleRealRead(keychainRead(t, trustSecPID, "/usr/bin/security"))
		if len(ops.alerts()) == 0 && !ops.frozen(trustSecPID) {
			t.Errorf("%s: read the login keychain and nothing was said", name)
		}
	}
}

// Mac look on 4h, line 5: ABA's own look was "noted (warn)" every time but
// the first after the service started. The start the record of process
// starts gives an ended sudo (the time of the event that told of it) isn't
// the one registered (the running process's) to the microsecond. Near
// enough is the same process; seconds apart is not.
func TestTrustChainStartFromAnotherSource(t *testing.T) {
	for name, c := range map[string]struct {
		off    int64
		judged bool
	}{
		"same start":      {0, false},
		"3 ms apart":      {3_000, false},
		"0.2 s earlier":   {-200_000, false},
		"2 seconds apart": {2_000_000, true},
	} {
		e, ops, _ := realLevel(t, "standard")
		trustChain(t, ops, e, trustSecPID, "/usr/bin/security", "/usr/bin/security dump-trust-settings")
		e.trustRd.procs = nil
		e.RegisterTrustRead(trustSudoPID, ops.CreateTime(trustSudoPID)+c.off)
		e.HandleRealRead(keychainRead(t, trustSecPID, "/usr/bin/security"))
		judged := len(ops.alerts()) != 0 || ops.frozen(trustSecPID)
		if judged != c.judged {
			t.Errorf("%s: judged %v, want %v (%s)", name, judged, c.judged, alertWords(ops.alerts()))
		}
	}
}

// goneTrustOps: security has ended and is gone by the time its read is
// judged (no start in the event either); the record of process starts
// still has it, started at recorded running image.
type goneTrustOps struct {
	*realOps
	recorded int64
	image    string
}

func (g *goneTrustOps) CreateTime(pid uint32) int64 {
	if pid == trustSecPID {
		return 0
	}
	return g.realOps.CreateTime(pid)
}
func (g *goneTrustOps) StartOf(pid uint32, _ time.Time) (int64, string) {
	if pid == trustSecPID {
		return g.recorded, g.image
	}
	return 0, ""
}

// Mac look on 4h, line 5, on the machine: the whole Mac's look, heard
// 284 ms late, had ended and was gone: "its start isn't known", "noted
// (warn)". Its start comes from the record of process starts, near the
// registered one; another program by that number on the record, or none
// there, is still judged.
func TestTrustLookGoneBeforeJudged(t *testing.T) {
	for name, c := range map[string]struct {
		off    int64
		image  string
		judged bool
	}{
		"recorded, 2 ms off":       {2_000, "/usr/bin/security", false},
		"recorded, other program":  {0, "/tmp/security", true},
		"recorded, seconds off":    {3_000_000, "/usr/bin/security", true},
		"not on the record either": {-1, "", true},
	} {
		e, ops, _ := realLevel(t, "standard")
		apple := provenance.Result{Signed: true, Valid: true, Signer: provenance.AppleSigner}
		ops.sigs["/usr/bin/security"] = apple
		ops.images[trustSecPID] = "/usr/bin/security"
		ops.cmds = map[uint32]string{}
		reg := ops.CreateTime(trustSecPID)
		g := &goneTrustOps{realOps: ops, recorded: reg + c.off, image: c.image}
		if c.off < 0 {
			g.recorded = 0
		}
		e.Ops = g
		e.RegisterTrustRead(trustSecPID, reg)
		oa := keychainRead(t, trustSecPID, "/usr/bin/security")
		oa.Exited = true
		e.HandleRealRead(oa)
		judged := len(ops.alerts()) != 0 || ops.frozen(trustSecPID)
		if judged != c.judged {
			t.Errorf("%s: judged %v, want %v (%s)", name, judged, c.judged, alertWords(ops.alerts()))
		}
	}
}
