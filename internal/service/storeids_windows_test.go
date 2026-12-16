package service

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/evtlog"
	"github.com/vulnix0x4/a-better-antivirus/internal/logx"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/recorder"
)

// a 4663 (an object was accessed: ReadData) as the Security log gives it.
const read4663 = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4663</EventID><Version>1</Version><Level>0</Level><Task>12800</Task><Opcode>0</Opcode><Keywords>0x8020000000000000</Keywords><TimeCreated SystemTime='%s'/><EventRecordID>%d</EventRecordID><Correlation/><Execution ProcessID='4' ThreadID='9480'/><Channel>Security</Channel><Computer>LAB</Computer><Security/></System><EventData><Data Name='SubjectUserSid'>S-1-5-21-1-2-3-1001</Data><Data Name='SubjectUserName'>bob</Data><Data Name='SubjectDomainName'>LAB</Data><Data Name='SubjectLogonId'>0x3c8a1</Data><Data Name='ObjectServer'>Security</Data><Data Name='ObjectType'>File</Data><Data Name='ObjectName'>%s</Data><Data Name='HandleId'>0x1f84</Data><Data Name='AccessList'>%%%%4416
				</Data><Data Name='AccessMask'>0x1</Data><Data Name='ProcessId'>0x%x</Data><Data Name='ProcessName'>C:\Users\bob\Downloads\reader.exe</Data><Data Name='ResourceAttributes'></Data></EventData></Event>`

// A real store's file read by any name is recorded as that file, from the
// Security log's event (what the test saw ABA miss on beta.19): by its 8.3
// short name (spelled out before anything compares it), by a hard link in
// another folder, by its own name after its profile folder was renamed,
// and a file in a watched folder that was renamed with it (a wallet's
// folder) even when it's newer than ABA's last look. Another file isn't.
func TestStoreReadByAnotherName(t *testing.T) {
	base := paths.Long(t.TempDir())
	ud := filepath.Join(base, "Chrome Test", "User Data")
	prof := filepath.Join(ud, "Default")
	wallet := filepath.Join(base, "Wallet Folder", "nkbihfbeogaeaoehlefnkodbefgpgknn")
	for _, d := range []string{prof, wallet, filepath.Join(base, "Elsewhere"), filepath.Join(base, "Temp")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	ld := filepath.Join(prof, "Login Data")
	walletLog := filepath.Join(wallet, "000003.log")
	other := filepath.Join(base, "Elsewhere", "notes.txt")
	for _, f := range []string{ld, walletLog, other} {
		if err := os.WriteFile(f, []byte("not a secret"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stores := []baits.Store{
		{ID: "chrome", Name: "your Chrome", Kind: "browser", Root: ud, Files: []string{"*/Login Data"}},
		{ID: "wallet", Name: "your wallet", Kind: "wallet", Root: wallet, Files: []string{"*"}},
	}
	s := &server{log: logx.New(filepath.Join(t.TempDir(), "service.log"), false), rec: recorder.New()}
	s.recDirs = map[string]string{strings.ToLower(prof): prof, strings.ToLower(wallet): wallet}
	s.recBusy, s.recCount = map[string]time.Time{}, recCounts{}
	s.rec.SetStores(stores, nil)
	s.indexStores(stores, time.Now())

	pid := uint32(0x7000)
	read := func(name string) (*evtlog.ObjectAccess, bool) {
		t.Helper()
		pid++
		ev, err := evtlog.Parse(fmt.Sprintf(read4663, time.Now().UTC().Format(time.RFC3339Nano), pid, name, pid))
		if err != nil {
			t.Fatal(err)
		}
		longObject(ev) // (heard's first step)
		oa, ok := ev.AsObjectAccess()
		if !ok {
			t.Fatal("not a 4663")
		}
		return oa, s.recordAudit(oa)
	}
	recorded := func(want string) bool {
		for _, o := range s.rec.OpenedSince(time.Time{}) {
			if o.PID == pid && strings.EqualFold(o.Path, want) {
				return true
			}
		}
		return false
	}
	check := func(what, name, want string) {
		t.Helper()
		if oa, ok := read(name); !ok || !recorded(want) {
			t.Errorf("%s (%s): recorded %v as %s, want %s", what, name, ok, oa.ObjectName, want)
		}
	}

	check("its own name", ld, ld)

	if sh := shortOf(t, ld); sh != "" {
		check("its short name", sh, ld)
	} else {
		t.Logf("no 8.3 short names on %s (fsutil 8dot3name query): the short-name read is skipped", base[:2])
	}

	link := filepath.Join(base, "Elsewhere", "x.db")
	if err := os.Link(ld, link); err != nil {
		t.Fatal(err)
	}
	check("a hard link in another folder", link, ld)

	if oa, ok := read(other); ok {
		t.Errorf("another file taken for a store's: %s", oa.ObjectName)
	}

	// (h) renamed first, read after
	moved := filepath.Join(ud, "Moved Away")
	if err := os.Rename(prof, moved); err != nil {
		t.Fatal(err)
	}
	check("its profile folder renamed", filepath.Join(moved, "Login Data"), ld)

	w2 := filepath.Join(base, "Temp", "w")
	if err := os.Rename(wallet, w2); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w2, "000004.log"), []byte("not a secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	check("a file in the renamed wallet folder", filepath.Join(w2, "000003.log"), walletLog)
	check("a newer file in the renamed wallet folder", filepath.Join(w2, "000004.log"), filepath.Join(wallet, "000004.log"))
}

// shortOf is p in 8.3 short names ("" when the volume makes none).
func shortOf(t *testing.T, p string) string {
	u, err := windows.UTF16PtrFromString(p)
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetShortPathName(u, &buf[0], uint32(len(buf)))
	if err != nil || n == 0 || int(n) > len(buf) {
		return ""
	}
	sh := windows.UTF16ToString(buf[:n])
	if !strings.Contains(sh, "~") {
		return ""
	}
	return sh
}
