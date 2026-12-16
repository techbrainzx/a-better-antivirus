package eswatch

import (
	"strings"
	"testing"
)

// Writes below a watched folder are reported: a file opened to write (read
// and write too), a new file, a copy's new file, a clone's, a rename's new
// name; reads, and writes elsewhere, are not. ABA's own writes never are.
func TestWriteDirs(t *testing.T) {
	const dir = "/Users/a/Library/Application Support/BetterDiscord/plugins"
	lines := []string{
		`{"process":{"audit_token":{"euid":501,"pid":10},"executable":{"path":"/tmp/x"}},"event_type":10,"time":"2026-12-10T12:00:00Z","event":{"open":{"fflag":3,"file":{"path":"` + dir + `/A.plugin.js"}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":11},"executable":{"path":"/bin/cat"}},"event_type":10,"time":"2026-12-10T12:00:00Z","event":{"open":{"fflag":1,"file":{"path":"` + dir + `/A.plugin.js"}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":12},"executable":{"path":"/bin/cp"}},"event_type":61,"time":"2026-12-10T12:00:00Z","event":{"clone":{"source":{"path":"/tmp/b"},"target_dir":{"path":"` + dir + `"},"target_name":"B.plugin.js"}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":13},"executable":{"path":"/bin/mv"}},"event_type":25,"time":"2026-12-10T12:00:00Z","event":{"rename":{"source":{"path":"/tmp/c"},"destination_type":1,"destination":{"new_path":{"dir":{"path":"` + strings.ToLower(dir) + `"},"filename":"C.plugin.js"}}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":14},"executable":{"path":"/x"}},"event_type":10,"time":"2026-12-10T12:00:00Z","event":{"open":{"fflag":2,"file":{"path":"/Users/a/Library/Application Support/BetterDiscord/data/x.json"}}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":15},"executable":{"path":"/bin/cp"}},"event_type":63,"time":"2026-12-10T12:00:00Z","event":{"copyfile":{"source":{"path":"/tmp/d"},"target_file":null,"target_dir":{"path":"` + dir + `"},"target_name":"D.plugin.js"}}}`,
		// A new file: macOS reports only its creation, not an open to write
		// (a shell's `echo x > file`, as seen in the mac night VM), in either
		// of the forms eslogger writes it.
		`{"process":{"audit_token":{"euid":501,"pid":16},"executable":{"path":"/bin/zsh"}},"event_type":13,"time":"2026-12-10T12:00:00Z","event":{"create":{"acl":null,"destination":{"existing_file":{"path":"` + dir + `/F.plugin.js"}},"destination_type":0}}}`,
		`{"process":{"audit_token":{"euid":501,"pid":17},"executable":{"path":"/tmp/y"}},"event_type":13,"time":"2026-12-10T12:00:00Z","event":{"create":{"destination_type":1,"destination":{"new_path":{"dir":{"path":"` + dir + `"},"filename":"G.plugin.js"}}}}}`,
		`{"process":{"audit_token":{"euid":0,"pid":` + itoa(self) + `},"executable":{"path":"/aba"}},"event_type":10,"time":"2026-12-10T12:00:00Z","event":{"open":{"fflag":2,"file":{"path":"` + dir + `/E.plugin.js"}}}}`,
	}
	w := New()
	var got []Event
	w.SyncWriteDirs([]string{dir}, func(e Event) { got = append(got, e) })
	w.read(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	want := []struct {
		pid  uint32
		path string
	}{{10, dir + "/A.plugin.js"}, {12, dir + "/B.plugin.js"}, {13, strings.ToLower(dir) + "/C.plugin.js"}, {15, dir + "/D.plugin.js"}, {16, dir + "/F.plugin.js"}, {17, dir + "/G.plugin.js"}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i, x := range want {
		if got[i].Proc.PID != x.pid || got[i].Path != x.path || got[i].Op != Write {
			t.Errorf("%d: %+v", i, got[i])
		}
	}
	// Nothing watched: nothing reported.
	w.SyncWriteDirs(nil, nil)
	got = nil
	w.read(strings.NewReader(strings.Join(lines, "\n") + "\n"))
	if len(got) != 0 {
		t.Errorf("%+v", got)
	}
}

func itoa(n uint32) string {
	var b []byte
	for {
		b = append([]byte{byte('0' + n%10)}, b...)
		if n /= 10; n == 0 {
			return string(b)
		}
	}
}
