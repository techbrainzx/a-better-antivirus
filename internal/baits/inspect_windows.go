package baits

import (
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// UseGuardInspection is set once at service startup. Reads only metadata.
// Repairs and migrations always go through the original checked filesystem.
func UseGuardInspection(inspect func(string, func(windows.Handle) bool) bool) {
	guardedFile = func(f config.BaitFile) (size int64, written time.Time, audited, inspected bool) {
		inspected = inspect(f.Path, func(h windows.Handle) bool {
			var info windows.ByHandleFileInformation
			if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return false
			}
			if f.Audit {
				var err error
				audited, err = winsec.HasBaitAuditHandle(h)
				if err != nil {
					return false
				}
			}
			size = int64(info.FileSizeHigh)<<32 | int64(info.FileSizeLow)
			written = time.Unix(0, info.LastWriteTime.Nanoseconds())
			return true
		})
		return
	}
	alreadyBlended = func(fs *bfs, f *config.BaitFile) bool {
		if f.Size == legacyEmptyDB || fs.sid == nil {
			return false
		}
		dir, err := windows.UTF16PtrFromString(filepath.Dir(f.Path))
		if err != nil {
			return false
		}
		parent, err := windows.GetFileAttributes(dir)
		if err != nil {
			return false
		}
		return inspect(f.Path, func(h windows.Handle) bool {
			var info windows.ByHandleFileInformation
			if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 {
				return false
			}
			return info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 &&
				(info.FileAttributes^parent)&windows.FILE_ATTRIBUTE_NOT_CONTENT_INDEXED == 0 &&
				info.CreationTime != info.LastWriteTime && fs.ownedByPerson(h)
		})
	}
}
