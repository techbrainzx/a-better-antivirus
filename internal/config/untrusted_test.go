package config

import (
	"encoding/json"
	"runtime"
	"testing"
)

func TestUntrustedFolderForms(t *testing.T) {
	u := UntrustedFolder{Path: "/a/b"}
	if f := u.Forms(); len(f) != 1 || f[0] != "/a/b" {
		t.Fatalf("forms %v", f)
	}
	u.Real = "/real/b"
	if f := u.Forms(); len(f) != 2 || f[1] != "/real/b" {
		t.Fatalf("forms %v", f)
	}
	c := Default()
	c.Untrusted = []UntrustedFolder{{Path: "/x"}, u}
	if i := c.UntrustedIndex("/real/b"); i != 1 {
		t.Fatalf("by real path: %d", i)
	}
	if i := c.UntrustedIndex("/a/b"); i != 1 {
		t.Fatalf("by chosen path: %d", i)
	}
	if i := c.UntrustedIndex("/a"); i != -1 {
		t.Fatalf("a parent isn't the folder: %d", i)
	}
	if runtime.GOOS == "windows" {
		c.Untrusted = []UntrustedFolder{{Path: `D:\Games\Cracked`}}
		if i := c.UntrustedIndex(`d:\games\cracked`); i != 0 {
			t.Fatalf("case: %d", i)
		}
	}
}

// Internet is blocked unless allowed: an old config, or a row without the
// field, reads as blocked.
func TestUntrustedJSON(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"untrusted":[{"path":"/d"},{"path":"/e","internet":true}]}`), &c); err != nil {
		t.Fatal(err)
	}
	if len(c.Untrusted) != 2 || c.Untrusted[0].Internet || !c.Untrusted[1].Internet {
		t.Fatalf("%+v", c.Untrusted)
	}
	b, _ := json.Marshal(Config{})
	if string(b) != "" && json.Valid(b) {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		if _, ok := m["untrusted"]; ok {
			t.Fatal("an empty list is written")
		}
	}
}
