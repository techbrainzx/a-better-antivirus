package people

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// order: the account at the start of the chain of processes (whoever signed
// in, before any `su admin` and sudo), the person at the screen, the account
// sudo was called from.
func order() []func() string {
	return []func() string{sessionPerson, consoleUser, env("SUDO_UID")}
}

// consoleUser is the person logged in at the screen (who owns /dev/console).
func consoleUser() string {
	fi, err := os.Stat("/dev/console")
	if err != nil {
		return ""
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	return strconv.FormatUint(uint64(st.Uid), 10)
}

func folders(home, uid string) config.UserInfo {
	// Where Mac apps keep their data: the nearest thing to AppData.
	support := filepath.Join(home, "Library", "Application Support")
	return config.UserInfo{
		Profile: home, Desktop: filepath.Join(home, "Desktop"), Documents: filepath.Join(home, "Documents"), Downloads: filepath.Join(home, "Downloads"),
		RoamingAppData: support, LocalAppData: support,
	}
}
