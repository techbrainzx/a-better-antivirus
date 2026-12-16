package procinfo

import "testing"

// A library put into the person's browser from a folder of their own, that
// nothing signs, counts; the signed ones every program gets (antivirus,
// graphics, accessibility, input methods), the system's and the browser's
// own never do.
func TestDLLPutIn(t *testing.T) {
	roots := []string{`C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`}
	image := `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
	signedOnes := map[string]bool{
		`C:\ProgramData\Some AV\hook64.dll`:                   true,
		`C:\Users\bob\AppData\Local\Discord\app-1.0\hook.dll`: true,
	}
	signed := func(p string) bool { return signedOnes[p] }
	honest := []string{
		image,
		`C:\Program Files (x86)\Microsoft\Edge\Application\131.0\msedge.dll`,
		`C:\Windows\System32\ntdll.dll`,
		`C:\Windows\System32\DriverStore\FileRepository\nv.inf_amd64\nvldumdx.dll`,
		`C:\Program Files\NVDA\lib\nvdaHelperRemote.dll`,
		`C:\Windows\System32\IME\IMEJP\imjptip.dll`,
		`C:\ProgramData\Some AV\hook64.dll`,
		`C:\Users\bob\AppData\Local\Discord\app-1.0\hook.dll`,
	}
	if p, found := dllPutIn(honest, image, roots, signed); found {
		t.Fatalf("honest libraries: %s", p)
	}
	for _, bad := range []string{
		`C:\Users\bob\AppData\Local\Temp\x\winhttp.dll`,
		`C:\ProgramData\Updater\core.dll`,
		`C:\Program Files Evil\x.dll`,
	} {
		if p, found := dllPutIn(append(honest, bad), image, roots, signed); !found || p != bad {
			t.Errorf("%s: %q %v", bad, p, found)
		}
	}
}
