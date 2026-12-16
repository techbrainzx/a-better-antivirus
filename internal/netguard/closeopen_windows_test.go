package netguard

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// needsService says why err only means the test isn't running with the
// service's rights ("" if it doesn't): marking a caught process's token
// (procinfo.MarkCaught) takes SeTcbPrivilege, which SYSTEM has and an
// administrator doesn't (NTSTATUS 0xC0000061, STATUS_PRIVILEGE_NOT_HELD).
func needsService(err error) string {
	if err == nil || !strings.Contains(err.Error(), "0xC0000061") {
		return ""
	}
	return "needs SYSTEM, the service's rights (SeTcbPrivilege marks a caught process): run it from a one-off task as SYSTEM, " +
		`schtasks /create /tn aba-ng /ru SYSTEM /sc once /st 23:59 /f /tr "cmd /c C:\lab\netguard.test.exe -test.run CutClosesWhatWasAlreadyOpen -test.v > C:\lab\ng.txt 2>&1", then schtasks /run /tn aba-ng`
}

// canCut: run as administrator (the Filtering Platform needs it).
func canCut(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		fail(t, "needs an administrator")
	}
}
