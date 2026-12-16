package people

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

func profiles() ([]Profile, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	data, err := exec.CommandContext(ctx, "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID").Output()
	if err != nil {
		return nil, err
	}
	var out []Profile
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		id, name := fields[1], fields[0]
		if uid, err := strconv.ParseUint(id, 10, 32); err == nil && uid >= 501 {
			if p, ok := localProfile(id, name, "/Users"); ok {
				out = append(out, p)
			}
		}
	}
	return out, nil
}
