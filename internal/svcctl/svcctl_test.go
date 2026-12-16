package svcctl

import "testing"

func TestFirstArg(t *testing.T) {
	for in, want := range map[string]string{
		`"C:\Program Files\File Access Monitor\famsvc.exe" service run`: `C:\Program Files\File Access Monitor\famsvc.exe`,
		`C:\x\famsvc.exe service run`:                                   `C:\x\famsvc.exe`,
		`  "/opt/a b/famsvc"`:                                           `/opt/a b/famsvc`,
		`/usr/lib/famsvc`:                                               `/usr/lib/famsvc`,
		`"unterminated`:                                                 `unterminated`,
		``:                                                              ``,
	} {
		if got := firstArg(in); got != want {
			t.Errorf("firstArg(%q) = %q, want %q", in, got, want)
		}
	}
}
