package config

import (
	"crypto/sha256"
	"encoding/json/v2"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// PortableProtection is the entire backup format. Keep it independent of
// Config so that new settings never become portable by accident. Every
// field is required and its zero value is invalid.
type PortableProtection struct {
	Format   string `json:"format"`
	Version  int    `json:"version"`
	Preset   string `json:"preset"`
	Agents   string `json:"agents"`
	RealData string `json:"realData"`
}

const MaxProtectionBackup = 1024

var (
	ErrProtectionBackup  = errors.New("invalid or unsupported ABA protection backup")
	ErrCustomProtection  = errors.New("a protection backup requires a built-in preset")
	ErrProtectionChanged = errors.New("preview these protection settings again before restoring")
)

func (p PortableProtection) valid() bool {
	return p.Format == "aba-protection" && p.Version == 1 &&
		(p.Preset == "alert" || p.Preset == "balanced" || p.Preset == "strict") &&
		(p.Agents == "trust" || p.Agents == "check") &&
		(p.RealData == RealDataOff || p.RealData == RealDataStandard || p.RealData == RealDataEvery)
}

// ParseProtectionBackup uses v2's exact spelling, duplicate name and UTF-8
// checks. Never return decoder diagnostics containing pasted text.
func ParseProtectionBackup(b []byte) (PortableProtection, error) {
	var p PortableProtection
	if len(b) > MaxProtectionBackup || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || !p.valid() {
		return PortableProtection{}, ErrProtectionBackup
	}
	return p, nil
}

// LoadProtectionConfig reads only the existing settings file. Leave the
// separately stored temporary trust grants and their upkeep alone.
func LoadProtectionConfig() (*Config, error) {
	c, err := loadConfigFrom(paths.ConfigFile())
	if err == nil && c.Version > CurrentConfigVersion {
		return nil, errors.New("these settings require a newer ABA")
	}
	return c, err
}

// ProtectionBackup refuses custom responses even if a hand-edited config
// still calls them a preset. A preset name must describe the whole response.
func (c *Config) ProtectionBackup() (PortableProtection, error) {
	if c == nil {
		return PortableProtection{}, ErrNotInstalled
	}
	p := PortableProtection{Format: "aba-protection", Version: 1, Preset: c.Preset, Agents: "trust", RealData: c.RealDataLevel()}
	if c.NoAgentTrust {
		p.Agents = "check"
	}
	preset, ok := PresetByID(p.Preset)
	if !p.valid() || !ok || !maps.EqualFunc(c.Responses, preset.Responses, slices.Equal[[]Action]) {
		return PortableProtection{}, ErrCustomProtection
	}
	return p, nil
}

// ProtectionPlan binds confirmation to both sides of the preview. Only the
// portable fields participate, so unrelated edits survive a restore.
type ProtectionPlan struct {
	Before PortableProtection `json:"before"`
	After  PortableProtection `json:"after"`
}

func ParseProtectionPlan(b []byte) (ProtectionPlan, error) {
	var p ProtectionPlan
	if len(b) > 2*MaxProtectionBackup || json.Unmarshal(b, &p, json.RejectUnknownMembers(true)) != nil || !p.Before.valid() || !p.After.valid() {
		return ProtectionPlan{}, ErrProtectionBackup
	}
	return p, nil
}

func (p ProtectionPlan) Digest() string {
	b, _ := json.Marshal(p) // strings and integers only
	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// RestoredProtection prepares a copy for one SaveConfig. The caller loads
// the installed config again on confirmation and checks the plan digest.
func (c *Config) RestoredProtection(p ProtectionPlan, confirm string) (*Config, error) {
	before, err := c.ProtectionBackup()
	if err != nil {
		return nil, err
	}
	if !p.After.valid() || before != p.Before || before == p.After || confirm != p.Digest() {
		return nil, ErrProtectionChanged
	}
	next := *c
	if before.Preset != p.After.Preset {
		if err := next.ApplyPreset(p.After.Preset); err != nil {
			return nil, err
		}
	}
	next.NoAgentTrust = p.After.Agents == "check"
	if before.RealData != p.After.RealData && !next.SetRealDataLevel(p.After.RealData) {
		return nil, ErrProtectionBackup
	}
	return &next, nil
}
