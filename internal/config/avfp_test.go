package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A whole Discord webhook address (scheme, host and /api/webhooks/) written
// out anywhere in aba.exe or aba-app.exe makes BitDefender's engine (and the
// six others that license it: eScan, ALYac, Arcabit, VIPRE, Emsisoft, GData)
// call ABA "Generic.GoDiscorder", a Go Discord stealer: ABA also carries the
// Discord token-store paths of its baits, and a stealer is a program with
// both. Measured on VirusTotal in 2026-11: one such string (a help example,
// an error message, a placeholder in the app) took aba.exe from 0 to 8 of 68
// engines. So the messages and examples describe the address in words
// instead; the checks themselves (discordHosts, discordPath, the app's own
// pattern) keep the host and the path apart and are fine.
func TestNoWholeWebhookAddressShips(t *testing.T) {
	root := filepath.Join("..", "..")
	var needles []string
	for _, host := range []string{"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"} {
		needles = append(needles, host+"/api/"+"webhooks")
	}
	checked := 0
	for _, dir := range []string{"cmd", "internal", "third_party"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				// Test data, the app's browser tests and its vendored
				// libraries never go into a program.
				if name == "testdata" || name == "uitest" || name == "node_modules" || name == "vendor" {
					return fs.SkipDir
				}
				return nil
			}
			ships := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
			if strings.Contains(filepath.ToSlash(p), "/frontend/") {
				ships = ships || strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".html")
			}
			if !ships {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			checked++
			for _, n := range needles {
				if strings.Contains(string(b), n) {
					t.Errorf("%s has a whole Discord webhook address (%s…): antivirus engines take that for a Discord stealer; describe it in words", p, n)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 100 {
		t.Fatalf("only %d files checked: is the walk looking in the right place?", checked)
	}
}

// The same for the services a hidden server lookup asks (TON's name system,
// public DNS-over-HTTPS resolvers: address resolution) and for
// the marker of Discord's encrypted tokens (the baits' fake Discord store):
// whole, next to the baits' store paths, they are a stealer's strings list.
// The code puts them together when it runs. The needles are put together
// here too, so this file doesn't trip itself.
func TestNoWholeLookupAddressShips(t *testing.T) {
	j := func(parts ...string) string { return strings.Join(parts, ".") }
	needles := []string{
		j("tonapi", "io"), j("toncenter", "com"), j("orbs", "network"),
		j("dns", "google"), "cloudflare-" + j("dns", "com"),
		j("dns", "quad9", "net"), j("dns", "mullvad", "net"), "adguard-" + j("dns", "com"), "application/" + "dns-message",
		"dQw4w9" + "WgXcQ",
	}
	root := filepath.Join("..", "..")
	checked := 0
	for _, dir := range []string{"cmd", "internal", "third_party"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if name == "testdata" || name == "uitest" || name == "node_modules" || name == "vendor" {
					return fs.SkipDir
				}
				return nil
			}
			ships := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
			if strings.Contains(filepath.ToSlash(p), "/frontend/") {
				ships = ships || strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".html")
			}
			ships = ships || name == "bait-places.txt"
			if !ships {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			checked++
			for _, n := range needles {
				if strings.Contains(strings.ToLower(string(b)), strings.ToLower(n)) {
					t.Errorf("%s has %q whole: put it together when the program runs (antivirus engines read it as a stealer's)", p, n)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 100 {
		t.Fatalf("only %d files checked: is the walk looking in the right place?", checked)
	}
}
