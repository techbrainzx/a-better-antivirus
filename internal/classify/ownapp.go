package classify

import (
	"debug/pe"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// OwnApp reports whether image (checked as sig) is an app in its own right:
// a desktop app installed and vouched for by its own code, whatever started
// it. Its reads count under itself, not under the terminal that started it
// (engine: budget.go, lineageOf). Typing `code .` is how many people open
// their editor; the app's reads are still the app's.
//
// Never one: a program nobody vouches for (unsigned, no package), a shell,
// an interpreter or a tool (ScriptHost: they do what they're told, so what
// counts is what told them), or a program only claiming to be an app by its
// name. What decides it, per system (ownApp):
//   - On every system: never in a folder you can write to.
//   - macOS: the main program of an app bundle (<App>.app/Contents/MacOS/,
//     the outermost bundle), in /Applications, with a valid signature that
//     names it (its signing identifier). Not Apple's own apps in the
//     system (Terminal, Script Editor run what they're given).
//   - Windows: a validly signed program built as a windowed (GUI) program,
//     not a console one, outside the Windows folder, and not one of
//     Windows' own programs (signed as a Windows component), wherever
//     its copy sits or whatever it's called: wscript, mshta, rundll32
//     are windowed programs that run what they're given.
//   - Linux: a program a package installed (only root can change it), that
//     a desktop entry of the system's own (not one in your home folder)
//     starts, not in a terminal.
func (c *Classifier) OwnApp(image string, sig provenance.Result) bool {
	if c == nil || image == "" || !sig.Valid || sig.Signer == "" || ScriptHost(filepath.Base(image)) || c.UserWritable(image) {
		// (Never in a folder you, or a program running as you, can write
		// to: Downloads, Temp, AppData, ~/Applications. A signed copy put
		// there, a renamed copy of a system program among them, would
		// get a fresh look per copy.)
		return false
	}
	return c.ownApp(image, sig)
}

// bundleMain reports whether image is the main program of an app bundle:
// in <App>.app/Contents/MacOS/ of the outermost bundle, not a helper app
// or a framework's program inside it.
func bundleMain(image string) bool {
	i := strings.Index(image, ".app/")
	if i < 0 {
		return false
	}
	name, ok := strings.CutPrefix(image[i+len(".app/"):], "Contents/MacOS/")
	return ok && name != "" && !strings.Contains(name, "/")
}

// windowedPE reports whether the program file at path is built as a
// windowed (GUI) Windows program, not a console one.
func windowedPE(path string) bool {
	f, err := pe.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		return h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI
	case *pe.OptionalHeader32:
		return h.Subsystem == pe.IMAGE_SUBSYSTEM_WINDOWS_GUI
	}
	return false
}
