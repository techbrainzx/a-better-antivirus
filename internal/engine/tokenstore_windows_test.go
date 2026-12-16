package engine

import (
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// bzkOps is realOps with the chain bzk334d left: an unsigned loader from
// Downloads (exited) started the official, signed Python it had unpacked
// into a Windows-looking folder of its own, running main.py.
type bzkOps struct{ *realOps }

const bzkLoader = `C:\Users\bob\Downloads\bzk334d\bzk334d.exe`

func (b *bzkOps) Lineage(uint32, int64) []procinfo.Ancestor {
	return []procinfo.Ancestor{{PID: 4100, Image: bzkLoader, CreateTime: 41000, Exited: true}}
}
func (b *bzkOps) Ancestors(uint32) []procinfo.Ancestor {
	return []procinfo.Ancestor{{PID: 4100, Image: bzkLoader, CreateTime: 41000, Exited: true}}
}
func (b *bzkOps) CommandLine(uint32) string {
	return `"C:\Users\bob\AppData\Local\Microsoft\Windows\NtProfileIndex\python.exe" AppHost\main.py`
}

// PC test 2026-12-14, bzk334d (runs 0537, 0610, 0624): main.py, in the
// signed python.exe the loader fetched, read the real Discord token store
// and was frozen only at the Discord PTB bait 111-130 ms later. Now at that
// read.
func TestBzk334dPythonFrozenAtTheRealDiscordRead(t *testing.T) {
	ops := &bzkOps{realOps: newRealOps()}
	e := New(ops, 1)
	cfg := config.Default()
	cfg.User = realUser()
	cfg.SetRealDataLevel(config.RealDataStandard)
	e.Configure(cfg, config.NewState())
	py := `C:\Users\bob\AppData\Local\Microsoft\Windows\NtProfileIndex\python.exe`
	const pid = 4200
	ops.images[pid] = py
	ops.sigs[py] = provenance.Result{Signed: true, Valid: true, Signer: "Python Software Foundation"}
	st := storeByID(t, "discord")
	e.HandleRealRead(readOf(st, pid, py, time.Now()))
	if !ops.frozen(pid) {
		t.Fatalf("not frozen at the real Discord read; log %q", ops.logs)
	}
	if as := ops.alerts(); len(as) != 1 || as[0].Tier != config.TierCritical {
		t.Fatalf("alerts %s", alertWords(as))
	}
}
