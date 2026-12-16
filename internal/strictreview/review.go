// Package strictreview derives the same proposed rules for Settings and the
// installed CLI. Only the latter may commit them.
package strictreview

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/trust"
)

var ErrIncomplete = errors.New("could not review all recent alerts and programs, retry the Strict review")

// History includes older warnings outside the app's display window. List
// skips damaged or unreadable files for History. For an approval, fail closed.
func History() ([]*alerts.Alert, error) {
	list, err := alerts.List(0)
	if err != nil {
		return nil, err
	}
	return CheckHistory(list)
}

// CheckHistory also validates a short list already read for Settings.
func CheckHistory(list []*alerts.Alert) ([]*alerts.Alert, error) {
	entries, err := os.ReadDir(paths.AlertsDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	seen := make(map[string]bool, len(list))
	for _, a := range list {
		seen[a.ID+".json"] = true
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") {
			if !e.Type().IsRegular() || !seen[e.Name()] {
				return nil, ErrIncomplete
			}
			delete(seen, e.Name())
		}
	}
	if len(seen) != 0 {
		return nil, ErrIncomplete
	}
	return list, nil
}

// Plan binds the complete candidate rules, their evidence and current
// settings. Ignore the generated note's wall-clock date across midnight.
func Plan(c *config.Config, list []*alerts.Alert, exists func(string) bool) ([]trust.Suggestion, string, error) {
	var failed bool
	if exists == nil {
		exists = func(p string) bool {
			st, err := os.Stat(p)
			if err != nil {
				if !errors.Is(err, os.ErrNotExist) {
					failed = true
				}
				return false
			}
			return !st.IsDir()
		}
	}
	items := trust.StrictCheck(list, c.Ignore, exists)
	if failed {
		return nil, "", ErrIncomplete
	}
	h := sha256.New()
	enc := json.NewEncoder(h)
	if err := enc.Encode(c); err != nil {
		return nil, "", err
	}
	seen := map[string]bool{}
	for _, s := range items {
		id := s.Rule.ID()
		if seen[id] {
			return nil, "", ErrIncomplete
		}
		seen[id] = true
		s.Rule.Note = ""
		if err := enc.Encode(s); err != nil {
			return nil, "", err
		}
	}
	return items, fmt.Sprintf("%x", h.Sum(nil)), nil
}
