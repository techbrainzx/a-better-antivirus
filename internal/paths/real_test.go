package paths

import "testing"

func TestOddWindowsParts(t *testing.T) {
	for p, odd := range map[string]bool{
		`C:\Program Files\A Better Antivirus\aba.exe`:  false,
		`C:\PROGRA~1\ABETTE~1\aba.exe`:                 true,
		`C:\Program Files\A Better Antivirus.\aba.exe`: true,
		`C:\Program Files\A Better Antivirus \aba.exe`: true,
		`C:\Windows.\System32\svchost.exe`:             true,
		`C:\Windows\System32\svchost.exe.`:             true,
		`C:\x\.\y.exe`:                                 false,
	} {
		if got := oddWindowsParts(p) != nil; got != odd {
			t.Errorf("%s: odd %v, want %v", p, got, odd)
		}
	}
}
