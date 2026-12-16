package people

import "testing"

func TestAccountLogin(t *testing.T) {
	for _, line := range []string{"root:x:0:0::/home/root:/bin/sh", "test:x:1001:1001::/var/lib/test:/bin/bash", "daemon:x:77:77::/home/test:/bin/bash", "sam:x:1000:1000::/home/sam:/bin/false", "guest:x:1001:1001::/home/guest:/bin/bash", "svc:x:2000:2000::/home/svc:/usr/sbin/nologin", "not a user"} {
		if _, _, ok := loginAccount(line); ok {
			t.Error("accepted", line)
		}
	}
	if id, name, ok := loginAccount("sam:x:1000:1000::/home/sam:/bin/bash"); !ok || id != "1000" || name != "sam" {
		t.Fatal("missing ordinary person")
	}
}
