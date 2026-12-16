package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Secrets are encrypted with a machine key and restricted to administrators.
type Secrets struct {
	DestinationRevision string          `json:"phoneRevision,omitempty"`
	Destination         json.RawMessage `json:"phone"`
	Beacon              BeaconConfig    `json:"canary"`

	AddressSeed string `json:"clipboardSeed,omitempty"`

	Reputation json.RawMessage `json:"virustotal,omitempty"`
	Heartbeat  json.RawMessage `json:"quiet,omitempty"`
}

type BeaconConfig struct {
	Email  string        `json:"email,omitempty"`
	Tokens []BeaconToken `json:"tokens,omitempty"`
}

type BeaconToken struct {
	Kind      string `json:"kind"` // aws_keys | web
	Token     string `json:"token"`
	AuthToken string `json:"authToken"`
	ManageURL string `json:"manageUrl"`
	BaitID    string `json:"baitId"`
	// Kind-specific payload (access key id/secret/region, or URL).
	Data map[string]string `json:"data"`
}

func LoadSecrets() (*Secrets, error) {
	b, err := os.ReadFile(paths.SecretsFile())
	if errors.Is(err, os.ErrNotExist) {
		return &Secrets{}, nil
	}
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil {
		return nil, err
	}
	plain, err := unprotect(raw)
	if err != nil {
		return nil, err
	}
	s := &Secrets{}
	return s, json.Unmarshal(plain, s)
}

func SaveSecrets(s *Secrets) error {
	plain, err := json.Marshal(s)
	if err != nil {
		return err
	}
	enc, err := protect(plain)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(paths.SecretsFile(), []byte(base64.StdEncoding.EncodeToString(enc))); err != nil {
		return err
	}
	// The system and administrators only, whatever the folder it's in allows.
	return restrictSecrets(paths.SecretsFile())
}
