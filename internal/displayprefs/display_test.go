package displayprefs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/i18n"
)

func TestPortableCodes(t *testing.T) {
	for _, lang := range append([]string{"system"}, i18n.Languages...) {
		for _, palette := range Palettes {
			for _, zoom := range []int{100, 125, 150, 175, 200} {
				p := Prefs{"dark", lang, zoom, palette}
				if got, err := Parse(p.Code()); err != nil || got != p {
					t.Fatalf("roundtrip %v: %+v %v", p, got, err)
				}
			}
		}
	}
	if got := (Prefs{"dark", "pt-BR", 150, "ice"}).Code(); got != "ABA-DISPLAY-1:dark:ice:pt-BR:150" {
		t.Fatal(got)
	}
	for _, code := range []string{"", "ABA-DISPLAY-2:dark:mint:en:125", "ABA-DISPLAY-1:dark:mint:uk", "ABA-DISPLAY-1:light:mint:en:0125", "ABA-DISPLAY-1:dark:ice:en:130", "ABA-DISPLAY-1:dark:mint:en:125:extra", "ABA-DISPLAY-1:auto:mint:en:125", "ABA-DISPLAY-1:dark:test:en:100", "ABA-DISPLAY-1:light:mint:fr-FR:100", strings.Repeat("x", 70)} {
		if _, err := Parse(code); err == nil {
			t.Fatalf("accepted %q", code)
		}
	}
}

func TestPortableSavePreservesPrivateFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "prefs.json")
	original := `{"theme":"light","lang":"en","zoom":100,"palette":"dusk","other":{"path":"private","token":"private"}}`
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil || p.Code() != "ABA-DISPLAY-1:light:dusk:en:100" {
		t.Fatalf("got %q, %v", p.Code(), err)
	}
	p.Zoom = 111
	if err := Save(path, p); err == nil {
		t.Fatal("accepted nonstandard zoom")
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != original {
		t.Fatal("invalid choice changed file")
	}
	p.Zoom = 150
	if err := Save(path, p); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	var kept struct{ Other struct{ Path, Token string } }
	if err != nil || json.Unmarshal(b, &kept) != nil || kept.Other.Path != "private" || kept.Other.Token != "private" {
		t.Fatal("lost an unrelated setting")
	}
	if got, err := Load(path); err != nil || got != p {
		t.Fatal("did not apply all fields")
	}
	if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Save(path, p); err == nil {
		t.Fatal("overwrote an unreadable file")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "broken" {
		t.Fatal("lost original contents")
	}
}
