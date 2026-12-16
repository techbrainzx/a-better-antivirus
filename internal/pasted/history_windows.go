package pasted

import (
	"strconv"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// The Run box's and the address bar's histories, under a person's own
// part of the registry. (Marked: put together when it runs.)
var (
	runKey   = strings.ReplaceAll(`Software\Microsoft\Windows\CurrentVersion\Explorer\Run|MRU`, "|", "")
	typedKey = strings.ReplaceAll(`Software\Microsoft\Windows\CurrentVersion\Explorer\Typed|Paths`, "|", "")
)

// historyDepth is how many of the newest entries are compared.
const historyDepth = 10

// ReadHistory is the newest entries of the Run box and of File Explorer's
// address bar of the person with the account sid (a person's: never the
// system's own accounts), from their part of the registry (HKEY_USERS\sid,
// there while they're signed in). Only held in memory to compare: see
// Windows.
func ReadHistory(sid string) History {
	var h History
	if !personSID(sid) {
		return h
	}
	if k, err := registry.OpenKey(registry.USERS, sid+`\`+runKey, registry.QUERY_VALUE); err == nil {
		order, _, _ := k.GetStringValue("MRUList")
		for _, c := range order {
			if len(h.Run) == historyDepth {
				break
			}
			if c < 'a' || c > 'z' {
				continue
			}
			if v, _, err := k.GetStringValue(string(c)); err == nil && v != "" {
				h.Run = append(h.Run, v)
			}
		}
		k.Close()
	}
	if k, err := registry.OpenKey(registry.USERS, sid+`\`+typedKey, registry.QUERY_VALUE); err == nil {
		for i := 1; i <= historyDepth; i++ {
			if v, _, err := k.GetStringValue("url" + strconv.Itoa(i)); err == nil && v != "" {
				h.Typed = append(h.Typed, v)
			}
		}
		k.Close()
	}
	return h
}
