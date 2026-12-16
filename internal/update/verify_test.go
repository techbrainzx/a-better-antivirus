package update

import (
	"context"
	"strings"
	"testing"
)

func TestCheckRelease(t *testing.T) {
	s := newFakeSite(t)
	files := map[string][]byte{AssetName("v9.9.9"): []byte("program"), "ABA-Setup.exe": []byte("setup"), "aba_v9.9.9_windows_amd64.zip": []byte("zip")}
	r := s.release("v9.9.9", files, "")
	s.manifest(Stable, r, "")
	ctx := context.Background()

	got, err := Latest(ctx, Stable)
	if err != nil || got == nil || got.Tag != "v9.9.9" {
		t.Fatalf("Latest: %v %v", got, err)
	}
	if b, err := Latest(ctx, Beta); b != nil || err != nil {
		t.Errorf("no beta manifest: %v %v", b, err)
	}
	checked, err := CheckRelease(ctx, got, nil, nil)
	if err != nil || len(checked) != 1+len(files) {
		t.Fatalf("CheckRelease: %d files, %v", len(checked), err)
	}
	if ok, err := Exists(ctx, "v9.9.9"); !ok || err != nil {
		t.Errorf("Exists: %v %v", ok, err)
	}
	if ok, err := Exists(ctx, "v9.9.10"); ok || err != nil {
		t.Errorf("Exists of one never published: %v %v", ok, err)
	}

	// A listed file that isn't there: an error, unless allowed.
	s.mu.Lock()
	delete(s.files, "/releases/v9.9.9/aba_v9.9.9_windows_amd64.zip")
	s.mu.Unlock()
	if _, err := CheckRelease(ctx, got, nil, nil); err == nil {
		t.Error("a missing file passed")
	}
	checked, err = CheckRelease(ctx, got, nil, func(name string) bool { return strings.HasSuffix(name, ".zip") })
	if err != nil {
		t.Fatal(err)
	}
	missing := 0
	for _, c := range checked {
		if c.Missing {
			missing++
		}
	}
	if missing != 1 {
		t.Errorf("%d missing, want 1", missing)
	}

	// Any file changed after signing: refused.
	for _, tamper := range []string{"ABA-Setup.exe", sumsName, sumsName + ".sig"} {
		s := newFakeSite(t)
		r := s.release("v9.9.9", files, tamper)
		if _, err := CheckRelease(ctx, r, nil, nil); err == nil {
			t.Errorf("tampered %s passed", tamper)
		}
	}
}
