package provenance

import "testing"

const msPublisher = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"

func TestPublisherID(t *testing.T) {
	for pub, want := range map[string]string{
		msPublisher: "8wekyb3d8bbwe",
		"CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US": "cw5n1h2txyewy",
	} {
		if got := publisherID(pub); got != want {
			t.Errorf("publisherID(%q) = %q, want %q", pub, got, want)
		}
	}
}

func TestParseFullName(t *testing.T) {
	good := map[string]pkgName{
		"Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe":     {"Microsoft.WindowsNotepad", "11.2312.18.0", "x64", "", "8wekyb3d8bbwe"},
		"5319275A.WhatsAppDesktop_2.2450.6.0_x64__cv1g1gvanyjgm":       {"5319275A.WhatsAppDesktop", "2.2450.6.0", "x64", "", "cv1g1gvanyjgm"},
		"Microsoft.Lang_1.0.0.0_neutral_split.scale-100_8wekyb3d8bbwe": {"Microsoft.Lang", "1.0.0.0", "neutral", "split.scale-100", "8wekyb3d8bbwe"},
	}
	for s, want := range good {
		got, ok := parseFullName(s)
		if !ok || got != want {
			t.Errorf("parseFullName(%q) = %+v, %v; want %+v", s, got, ok, want)
		}
	}
	for _, s := range []string{
		"", "Microsoft.WindowsNotepad_8wekyb3d8bbwe", // a family name, not a full name
		"Microsoft.WindowsNotepad_11.2312.18_x64__8wekyb3d8bbwe",    // 3-part version
		"Microsoft.WindowsNotepad_11.2312.18.0_mips__8wekyb3d8bbwe", // no such architecture
		"Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwi",  // 'i' isn't in the alphabet
		"Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbw",   // 12 characters
		"Deleted", "MutableBackup", "Microsoft Notepad_1.0.0.0_x64__8wekyb3d8bbwe", // a space
	} {
		if _, ok := parseFullName(s); ok {
			t.Errorf("parseFullName(%q) accepted", s)
		}
	}
}

func TestPackageRoot(t *testing.T) {
	root, full, ok := packageRoot(`C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe\Notepad\Notepad.exe`)
	if !ok || full != "Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe" ||
		root != `C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe` {
		t.Fatalf("got %q %q %v", root, full, ok)
	}
	if root, _, ok := packageRoot(`\\?\D:\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe\Notepad.exe`); !ok || root != `D:\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe` {
		t.Fatalf("\\\\?\\ path: %q %v", root, ok)
	}
	for _, p := range []string{
		`C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe`, // the folder itself
		`C:\Program Files\WindowsApps\Deleted\x.exe`,
		`C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_8wekyb3d8bbwe\x.exe`,
		`C:\Users\me\Downloads\Notepad.exe`,
		`C:\Program Files\WindowsApps\Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe\..\..\..\Users\me\x.exe`,
	} {
		if _, _, ok := packageRoot(p); ok {
			t.Errorf("packageRoot(%q) accepted", p)
		}
	}
}

func manifest(name, pub, ver, display string) appxManifest {
	var m appxManifest
	m.Identity.Name, m.Identity.Publisher, m.Identity.Version = name, pub, ver
	m.Properties.PublisherDisplayName = display
	return m
}

func TestPackageSigner(t *testing.T) {
	notepad := "Microsoft.WindowsNotepad_11.2312.18.0_x64__8wekyb3d8bbwe"
	if s := packageSigner(notepad, manifest("Microsoft.WindowsNotepad", msPublisher, "11.2312.18.0", "Microsoft Corporation")); s != "Microsoft Corporation" {
		t.Errorf("Notepad: %q", s)
	}
	// The manifest has to be this package's.
	if s := packageSigner(notepad, manifest("Microsoft.WindowsCalculator", msPublisher, "11.2312.18.0", "")); s != "" {
		t.Errorf("another name: %q", s)
	}
	if s := packageSigner(notepad, manifest("Microsoft.WindowsNotepad", msPublisher, "11.2312.19.0", "")); s != "" {
		t.Errorf("another version: %q", s)
	}
	fake := "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US, OID.2.25.311729368913984317654407730594956997722=1"
	if s := packageSigner(notepad, manifest("Microsoft.WindowsNotepad", fake, "11.2312.18.0", "Microsoft Corporation")); s != "" {
		t.Errorf("a publisher whose ID isn't the folder's: %q", s)
	}

	// Another publisher: the name it publishes under.
	spotifyPub := "CN=453637B3-4E12-4CDF-B0D3-2A3C863BF6EF"
	id := publisherID(spotifyPub)
	full := "SpotifyAB.SpotifyMusic_1.250.1.0_x64__" + id
	if s := packageSigner(full, manifest("SpotifyAB.SpotifyMusic", spotifyPub, "1.250.1.0", "Spotify AB")); s != "Spotify AB" {
		t.Errorf("Spotify: %q", s)
	}
	// …never a name claiming Microsoft, nor a resource reference or a GUID.
	if s := packageSigner(full, manifest("SpotifyAB.SpotifyMusic", spotifyPub, "1.250.1.0", "Microsoft Corporation")); s != "Store publisher "+id {
		t.Errorf("claims Microsoft: %q", s)
	}
	if s := packageSigner(full, manifest("SpotifyAB.SpotifyMusic", spotifyPub, "1.250.1.0", "ms-resource:Publisher")); s != "Store publisher "+id {
		t.Errorf("resource reference: %q", s)
	}
	orgPub := "CN=Example Ltd, O=Example Ltd, C=GB"
	orgFull := "Example.App_1.0.0.0_x64__" + publisherID(orgPub)
	if s := packageSigner(orgFull, manifest("Example.App", orgPub, "1.0.0.0", "")); s != "Example Ltd" {
		t.Errorf("organisation: %q", s)
	}
}

func TestParseManifest(t *testing.T) {
	b := []byte(`<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" IgnorableNamespaces="uap">
  <Identity Name="Microsoft.WindowsNotepad" Publisher="` + msPublisher + `" Version="11.2312.18.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>ms-resource:AppName</DisplayName><PublisherDisplayName>Microsoft Corporation</PublisherDisplayName></Properties>
</Package>`)
	m, ok := parseManifest(b)
	if !ok || m.Identity.Name != "Microsoft.WindowsNotepad" || m.Identity.Publisher != msPublisher || m.Identity.Version != "11.2312.18.0" ||
		m.Properties.PublisherDisplayName != "Microsoft Corporation" {
		t.Fatalf("got %+v %v", m, ok)
	}
	if _, ok := parseManifest([]byte(`<Package/>`)); ok {
		t.Fatal("empty manifest accepted")
	}
}

func TestOriginVouches(t *testing.T) {
	for o, want := range map[uint32]bool{0: false, 1: false, 2: true, 3: true, 4: false, 5: false, 6: false} {
		if originVouches(o) != want {
			t.Errorf("origin %d: %v", o, !want)
		}
	}
}
