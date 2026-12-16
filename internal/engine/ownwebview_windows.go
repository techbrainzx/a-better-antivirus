package engine

import (
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/sysenv"
)

// programFilesRoots are the machine's Program Files folders (from HKLM:
// sysenv), where the WebView2 runtime installs (ownwebview.go).
func programFilesRoots() []string {
	d := sysenv.Machine().Defaults()
	return []string{d.ProgramFilesX86, d.ProgramFiles}
}

func abaWebViewData(dir string) bool {
	root := strings.TrimRight(paths.AppWebViewRoot(), `\`)
	if root == "" || strings.Contains(dir, "..") {
		return false
	}
	d := strings.ToLower(dir)
	r := strings.ToLower(root)
	if strings.HasPrefix(d, r+`\`) && len(d) > len(r)+1 {
		return true
	}
	if rest, ok := strings.CutPrefix(d, r+"-"); ok {
		hex, sub, _ := strings.Cut(rest, `\`)
		return hex != "" && strings.Trim(hex, "0123456789abcdef") == "" && sub != ""
	}
	return false
}
