// Package displayprefs contains only the four portable appearance preferences.
// It never reads the service configuration, alert records or credentials.
package displayprefs

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

type Prefs struct {
	Theme   string `json:"theme"`
	Lang    string `json:"lang"`
	Zoom    int    `json:"zoom"`
	Palette string `json:"palette"`
}

var Palettes = []string{"mint", "ice", "dusk", "brass", "graphite"}

func Default() Prefs { return Prefs{Theme: "system", Lang: "system", Zoom: 100, Palette: "mint"} }

func KnownPalette(name string) bool {
	return name == "mint" || (slices.Contains(Palettes, name))
}

func (p Prefs) Valid() bool { return p == p.Clean() }

// Clean handles older local files field by field. Imported backups must
// match every field exactly instead of accepting these defaults.
func (p Prefs) Clean() Prefs {
	d := Default()
	if p.Theme == "dark" || p.Theme == "light" {
		d.Theme = p.Theme
	}
	if i18n.Supported(p.Lang) {
		d.Lang = p.Lang
	}
	switch p.Zoom {
	case 100, 125, 150, 175, 200:
		d.Zoom = p.Zoom
	}
	if KnownPalette(p.Palette) {
		d.Palette = p.Palette
	}
	return d
}

const prefix = "ABA-DISPLAY-1"

// Code deliberately lists each field instead of marshalling a settings file.
func (p Prefs) Code() string {
	if !p.Valid() {
		return ""
	}
	return fmt.Sprintf("%s:%s:%s:%s:%d", prefix, p.Theme, p.Palette, p.Lang, p.Zoom)
}

func Parse(code string) (Prefs, error) {
	if len(code) <= 64 {
		parts := strings.Split(code, ":")
		if len(parts) == 5 && parts[0] == prefix {
			n, _ := strconv.Atoi(parts[4])
			p := Prefs{Theme: parts[1], Palette: parts[2], Lang: parts[3], Zoom: n}
			if p.Code() == code {
				return p, nil
			}
		}
	}
	return Prefs{}, errors.New("invalid or unsupported ABA display backup")
}

// File is the app's fixed settings file. On Unix the service may have left
// another HOME when starting the app, so ask the user database.
func File() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(paths.AppDir(), "prefs.json")
	}
	u, err := user.Current()
	if err != nil || !filepath.IsAbs(u.HomeDir) || u.HomeDir == "/" {
		return ""
	}
	dir := ".config"
	if runtime.GOOS == "darwin" {
		dir = "Library/Application Support"
	}
	return filepath.Join(u.HomeDir, dir, "ABA", "app-prefs.json")
}

func local(path string) ([]byte, error) {
	if path == "" {
		return nil, os.ErrInvalid
	}
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return nil, os.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > 4096 {
		return nil, os.ErrInvalid
	}
	return b, nil
}

// Load distinguishes missing preferences (defaults) from a read failure.
// The UI can still show the defaults when the saved copy is unreadable.
func Load(path string) (Prefs, error) {
	b, err := local(path)
	if err != nil || b == nil {
		return Default(), err
	}
	var p Prefs
	if err := json.Unmarshal(b, &p); err != nil {
		return Default(), err
	}
	return p.Clean(), nil
}

// Save stages a complete record beside the destination, preserving fields
// from newer desktop builds without ever exporting them.
func Save(path string, p Prefs) error {
	if !p.Valid() {
		return os.ErrInvalid
	}
	old, err := local(path)
	if err != nil {
		return err
	}
	data, _ := json.Marshal(p)
	if old != nil {
		var fields map[string]json.RawMessage
		if json.Unmarshal(old, &fields) != nil || fields == nil {
			return os.ErrInvalid
		}
		for k := range fields {
			switch strings.ToLower(k) {
			case "theme", "lang", "zoom", "palette":
				delete(fields, k)
			}
		}
		if err := json.Unmarshal(data, &fields); err != nil {
			return err
		}
		data, err = json.Marshal(fields)
		if err != nil {
			return err
		}
	}
	if len(data)+1 > 4096 {
		return os.ErrInvalid
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".display-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
