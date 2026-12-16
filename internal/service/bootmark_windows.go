package service

import (
	"strconv"

	"golang.org/x/sys/windows/registry"

	"github.com/vulnix0x4/a-better-antivirus/internal/netrec"
	"github.com/vulnix0x4/a-better-antivirus/internal/offwatch"
)

// bootMark names this boot of Windows: the boot count Windows keeps (one
// more each start), else when it started to the second ("" if neither can
// be read: then nothing kept is believed).
func bootMark() string {
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, registry.QUERY_VALUE); err == nil {
		n, _, err := k.GetIntegerValue("BootId")
		k.Close()
		if err == nil && n != 0 {
			return "b" + strconv.FormatUint(n, 10)
		}
	}
	if t := offwatch.BootTime(); !t.IsZero() {
		return "t" + strconv.FormatInt(t.Unix(), 10)
	}
	return ""
}

// keptRecord is the record kept across a restart: the network record,
// which keeps who started what on Windows (while it runs).
func (s *server) keptRecord() *netrec.Record { return s.netRec }
