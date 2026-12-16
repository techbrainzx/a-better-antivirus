package baits

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPackagedBrowserStores(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	usePlaces(inUseFile, "windows")
	u := storeUser(t)
	u.LocalAppData = filepath.Join(u.Profile, "local [user]")
	pkgs := filepath.Join(u.LocalAppData, "Packages")
	cases := []struct{ id, dir, rel string }{
		{"firefox-profile@store", "Mozilla.Firefox_pub/LocalCache/Roaming/Mozilla/Firefox", "Profiles/a.default-release/logins.json"},
		{"chromium@store", "Vendor.Chromium_pub/LocalCache/Local/Chromium/User Data", "Profile 3/Network/Cookies"},
		{"brave-profile@store", "BraveSoftware.BraveBrowser_pub/LocalCache/Local/BraveSoftware/Brave-Browser/User Data", "Default/Login Data"},
		{"opera-gx@store", "Vendor.OperaGX_pub/LocalCache/Roaming/Opera Software/Opera GX Stable", "Default/Web Data"},
	}
	if _, ok := find(RealStores(u, nil), cases[0].id); ok {
		t.Fatal("listed an absent package")
	}
	for _, tc := range cases {
		if err := os.MkdirAll(filepath.Join(pkgs, filepath.FromSlash(tc.dir)), 0700); err != nil {
			t.Fatal(err)
		}
	}
	stores := RealStores(u, map[string]bool{"firefox": true, "brave": true, "opera-gx": true})
	for _, tc := range cases {
		root := filepath.Join(pkgs, filepath.FromSlash(tc.dir))
		st, ok := find(stores, tc.id)
		if !ok || st.Root != root || !st.Matches(filepath.Join(root, filepath.FromSlash(tc.rel))) || st.Matches(filepath.Join(root, "notes.txt")) {
			t.Errorf("unexpected store %s: %+v", tc.id, st)
		}
	}
	if owner, _, ok := OwnerOf(cases[0].id); !ok || owner.Signer != "Mozilla" {
		t.Fatal("lost publisher check")
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(pkgs, "Mozilla.Firefox_pub"), filepath.Join(pkgs, "Firefox_other")); err != nil {
			t.Fatal(err)
		}
		hits := 0
		for _, st := range RealStores(u, nil) {
			if st.ID == cases[0].id {
				hits++
			}
		}
		if hits != 1 {
			t.Fatalf("followed a linked package (%d)", hits)
		}
	}
}
