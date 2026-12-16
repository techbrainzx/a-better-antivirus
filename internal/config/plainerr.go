package config

import "github.com/vulnix0x4/a-better-antivirus/internal/plainerr"

func init() { plainerr.Recognize(plainerr.Is(plainerr.NotInstalled, ErrNotInstalled)) }
