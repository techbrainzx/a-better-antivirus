package install

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
)

func TestReplaceProgramKeepsOriginalOnFailure(t *testing.T) {
	for _, failure := range []string{"missing stage", "truncated replacement", "read error", "empty input"} {
		t.Run(failure, func(t *testing.T) {
			dir := t.TempDir()
			dst, tmp := filepath.Join(dir, "program"), filepath.Join(dir, "stage")
			if err := os.WriteFile(dst, []byte("original"), 0o755); err != nil {
				t.Fatal(err)
			}
			var err error
			switch failure {
			case "missing stage":
				err = replaceProgram(tmp, dst, 3)
			case "truncated replacement":
				if err := os.WriteFile(tmp, []byte("x"), 0o755); err != nil {
					t.Fatal(err)
				}
				err = replaceProgram(tmp, dst, 3)
			case "read error":
				err = copyInto(io.MultiReader(strings.NewReader("partial"), iotest.ErrReader(io.ErrUnexpectedEOF)), dst)
				if !errors.Is(err, io.ErrUnexpectedEOF) {
					t.Fatal(err)
				}
			case "empty input":
				err = copyInto(strings.NewReader(""), dst)
			}
			if err == nil {
				t.Fatal("replacement unexpectedly succeeded")
			}
			if b, err := os.ReadFile(dst); err != nil || string(b) != "original" {
				t.Fatalf("original lost: %q, %v", b, err)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
				t.Fatalf("unexpected leftovers: %v, %v", files, err)
			}
		})
	}
}
