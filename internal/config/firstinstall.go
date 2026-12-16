package config

import "sync/atomic"

// firstInstall: this process is setting ABA up where no ABA service is
// registered (install.FreshDataDir). The data folder is then only kept if
// SYSTEM, the Administrators group or Windows' installer owns it (Windows:
// claimDir), never because an administrator's own account does.
var firstInstall atomic.Bool

// SetFirstInstall says whether this process is a first install.
func SetFirstInstall(on bool) { firstInstall.Store(on) }
