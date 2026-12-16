package people

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func loginAccount(line string) (string, string, bool) {
	f := strings.Split(line, ":")
	if len(f) != 7 || !humanName(f[0]) || !strings.HasPrefix(filepath.Clean(f[5]), "/home/") {
		return "", "", false
	}
	uid, err := strconv.ParseUint(f[2], 10, 32)
	if err != nil || uid < 1000 || uid == 65534 || !filepath.IsAbs(f[6]) {
		return "", "", false
	}
	switch filepath.Base(f[6]) {
	case "nologin", "false", "true", "sync", "halt", "shutdown":
		return "", "", false
	}
	return f[2], f[0], true
}

func profiles() ([]Profile, error) {
	data, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil, err
	}
	var out []Profile
	for _, line := range strings.Split(string(data), "\n") {
		if id, name, ok := loginAccount(line); ok {
			if p, ok := localProfile(id, name, "/home"); ok {
				out = append(out, p)
			}
		}
	}
	return out, nil
}
