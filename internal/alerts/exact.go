package alerts

import (
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

var fullID = regexp.MustCompile(`^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$`)

// ValidID recognizes full IDs. Interactive short IDs are never accepted here.
func ValidID(id string) bool { return fullID.MatchString(id) }

// LoadExact reads one saved alert for an action. Never fall back to prefix
// matching when a file disappears between review and confirmation.
func LoadExact(id string) (*Alert, error) {
	if !ValidID(id) {
		return nil, fmt.Errorf("not an alert: %q", id)
	}
	return readExact(file(id), id)
}

func readExact(path, id string) (*Alert, error) {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("no alert %s", id)
	}
	f, err := paths.OpenRegular(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !os.SameFile(fi, opened) {
		return nil, errors.New("the saved alert changed while opening it")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	a, err := decodeAlert(data, id)
	if err != nil {
		return nil, err
	}
	if a.ID != id {
		return nil, errors.New("the saved alert doesn't match the requested ID")
	}
	return a, nil
}
