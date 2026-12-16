package appsec

import (
	"errors"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/plainerr"
)

func init() {
	plainerr.Recognize(func(err error) plainerr.Cause {
		var re *RuntimeError
		switch {
		case errors.Is(err, ErrDataFolderForeign):
			return plainerr.DataFolderForeign
		case errors.As(err, &re):
			return plainerr.WebView2
		case errors.Is(err, ErrWritable), errors.Is(err, ErrLink):
			var we *writableError
			if errors.As(err, &we) && we.path != "" && !InData(we.path) {
				return plainerr.WebView2
			}
			return plainerr.DataFolderOpen
		}
		return ""
	})
}

// InData reports whether p is ABA's data folder or in it.
func InData(p string) bool { return InsideRoot(paths.DataDir(), p) || p == paths.DataDir() }
