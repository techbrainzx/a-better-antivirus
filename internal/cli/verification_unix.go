//go:build darwin || linux

package cli

import (
	"os"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func automaticReady(who config.UserInfo, target string) bool {
	fi, err := os.Lstat(target)
	return err == nil && fi.Mode().IsRegular()
}

func startBaitReader(self []byte, target, sid string) (*testReader, error) {
	return startTestReader(self, target)
}

func (r *testReader) release() error {
	_, err := r.gate.Write([]byte{1})
	r.gate.Close()
	r.gate = nil
	return err
}
