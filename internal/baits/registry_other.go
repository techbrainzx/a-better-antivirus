//go:build !windows

package baits

import "github.com/vulnix0x4/a-better-antivirus/internal/config"

// Only Windows has a registry: a bait sets no values elsewhere (the bait
// places file allows "registry" lines only in Windows' part).

func regPresent(config.UserInfo, RegSpec) bool                { return false }
func setRegistry(config.UserInfo, []RegSpec) []config.BaitReg { return nil }
func clearRegistry(config.UserInfo, []config.BaitReg)         {}
