package engine

// A wallet add-on's data inside a browser's profile is named as the wallet
// ("your real Phantom wallet (in Chrome)"), never as the browser's, for
// every add-on the bait places list and every Chromium-family browser here
// (Windows pass 2026-12-10, step 8: Phantom in Chrome was said as "your
// Chrome").

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
)

// walletAddons are the wallet add-ons the places list (name by its folder,
// the add-on's ID), with MetaMask (listed as a browser secret alone).
func walletAddons(t *testing.T) map[string]string {
	t.Helper()
	// (From the source tree, wherever the test binary runs: as baitstest
	// finds it, not by the working folder.)
	_, me, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("can't tell where the source is")
	}
	f, err := os.Open(filepath.Join(filepath.Dir(me), "..", "baits", baits.PlacesFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{"nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask"}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l, ok := strings.CutPrefix(sc.Text(), "wallet-addon")
		if !ok {
			continue
		}
		name, pat, ok := strings.Cut(strings.TrimSpace(l), "|")
		if !ok {
			continue
		}
		dir := strings.TrimSuffix(pat, "/*")
		out[dir[strings.LastIndex(dir, "/")+1:]] = name
	}
	if len(out) < 17 {
		t.Fatalf("only %d wallet add-ons in the places", len(out))
	}
	return out
}

func TestRealStoreOfNamesEveryWalletAddonInEveryBrowser(t *testing.T) {
	addons := walletAddons(t)
	browsers := 0
	for _, st := range realStores(t, baits.StoreBrowser) {
		root := filepath.Join(st.Root, "Default")
		if strings.Contains(strings.ToLower(st.Name), "opera") {
			root = st.Root // (Opera keeps its profile in its own folder)
		}
		// Firefox keeps an add-on's data under a name of its own for each
		// install (moz-extension+++<uuid>): never a wallet by its folder.
		if strings.Contains(strings.ToLower(st.Name), "firefox") {
			r, first := RealStoreOf(st, filepath.Join(st.Root, "x.default-release", "logins.json"))
			if r.Kind != baits.StoreBrowser || r.In != "" || first != st.ID {
				t.Errorf("%s: %+v (%s)", st.Name, r, first)
			}
			continue
		}
		browsers++
		app := realApp(st.Name)
		for id, name := range addons {
			p := filepath.Join(root, "Local Extension Settings", id, "000003.log")
			r, first := RealStoreOf(st, p)
			if r.Kind != baits.StoreWallet || r.Name != "your "+name+" wallet" || r.In != app || r.ID != st.ID || first == st.ID {
				t.Errorf("%s %s: %+v (first %q)", st.Name, name, r, first)
				continue
			}
			if got, want := realWhat(realApp(r.Name), r.Kind, r.In), "your real "+name+" wallet (in "+app+")"; got != want {
				t.Errorf("%q, want %q", got, want)
			}
		}
		// The browser's own files stay the browser's.
		if r, first := RealStoreOf(st, filepath.Join(root, "Login Data")); r.Kind != baits.StoreBrowser || r.In != "" || first != st.ID {
			t.Errorf("%s Login Data: %+v", st.Name, r)
		}
	}
	if browsers == 0 {
		t.Skip("no Chromium-family browser's store here")
	}
}

// The test's run: an unknown program reads Phantom in Chrome, then
// Firefox's logins: frozen at the second, and both said by name.
func TestStandardWalletAddonThenAnotherBrowser(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	chrome, _ := chromeStore(t)
	var ff baits.Store
	for _, st := range realStores(t, baits.StoreBrowser) {
		if strings.Contains(strings.ToLower(st.Name), "firefox") {
			ff = st
		}
	}
	if ff.ID == "" {
		t.Skip("no Firefox store here")
	}
	const pid = 425901
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	read := func(st baits.Store, path string, at time.Time) *detect.Access {
		r, _ := RealStoreOf(st, path)
		return &detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: img, Path: path, Real: &r}
	}
	e.HandleRealRead(read(chrome, filepath.Join(chrome.Root, "Default", "Local Extension Settings", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "000003.log"), now))
	if ops.frozen(pid) {
		t.Fatal("frozen at the first app")
	}
	e.HandleRealRead(read(ff, filepath.Join(ff.Root, "x.default-release", "logins.json"), now.Add(120*time.Millisecond)))
	as := ops.alerts()
	if !ops.frozen(pid) || len(as) != 1 {
		t.Fatalf("frozen %v, %d alerts", ops.frozen(pid), len(as))
	}
	a := as[0]
	want := "your real Phantom wallet (in Chrome) and your real " + realApp(ff.Name) + " passwords and cookies"
	if !strings.Contains(a.Title, want) {
		t.Errorf("title %q, want %q", a.Title, want)
	}
	if m := a.Verdict.RealData; len(m.Also) != 1 || m.Also[0].App != "Phantom" || m.Also[0].In != "Chrome" || m.Also[0].Kind != baits.StoreWallet {
		t.Errorf("verdict %+v", m)
	}
}

// Chrome's own passwords, then a wallet add-on in the same Chrome: one
// app (as before), so only noted; a second browser after them names both
// of Chrome's.
func TestStandardWalletAddonIsItsBrowsersApp(t *testing.T) {
	e, ops, _ := realLevel(t, config.RealDataStandard)
	chrome, _ := chromeStore(t)
	_, other := twoBrowsers(t)
	if strings.EqualFold(realApp(other.Name), realApp(chrome.Name)) {
		other, _ = twoBrowsers(t)
	}
	const pid = 425902
	img := downloaded()
	ops.images[pid] = img
	allowToday(e, img)
	now := time.Now()
	read := func(st baits.Store, path string, at time.Time) *detect.Access {
		r, _ := RealStoreOf(st, path)
		return &detect.Access{Time: at, Op: detect.OpRead, PID: pid, Image: img, Path: path, Real: &r}
	}
	e.HandleRealRead(read(chrome, filepath.Join(chrome.Root, "Default", "Login Data"), now))
	e.HandleRealRead(read(chrome, filepath.Join(chrome.Root, "Default", "Local Extension Settings", "bfnaelmomeimhlpmgjnjophhpkkoljpa", "000003.log"), now.Add(time.Second)))
	if ops.frozen(pid) || len(ops.alerts()) != 0 {
		t.Fatalf("one browser's profile acted on: %s", alertWords(ops.alerts()))
	}
	e.HandleRealRead(readOf(other, pid, img, now.Add(2*time.Second)))
	as := ops.alerts()
	if !ops.frozen(pid) || len(as) != 1 {
		t.Fatalf("frozen %v, %d alerts", ops.frozen(pid), len(as))
	}
	if !strings.Contains(as[0].Title, "Phantom wallet (in Chrome)") || !strings.Contains(as[0].Title, "your real Chrome passwords") {
		t.Errorf("title %q", as[0].Title)
	}
}
