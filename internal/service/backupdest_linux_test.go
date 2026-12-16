package service

import (
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestBackupLinuxKernelMountIdentity(t *testing.T) {
	vol := func(string) string { return "disk-7" }
	const prefix = "47 1 8:7 / /mnt/backup rw - "
	local := linuxBackupMount(prefix+"ext4 /dev/sda7 rw", "8:7", vol)
	if local.ID != "disk-7" || local.Kind != config.DestVolume {
		t.Fatal(local)
	}
	for _, line := range []string{
		prefix + "fuse.sshfs user@server:/x rw", prefix + "cifs //nas/backup rw", prefix + "nfs nas:/data rw,addr=nas",
		"47 1 8:9 / /mnt/backup rw - ext4 /dev/sda7 rw",
	} {
		if d := linuxBackupMount(line, "8:7", vol); d.Valid() {
			t.Fatalf("unknown mount: %+v", d)
		}
	}
	const source = prefix + "cifs //nas/backup rw,addr="
	a := linuxBackupMount(source+"10.0.0.1", "8:7", vol)
	b := linuxBackupMount(source+"10.0.0.2", "8:7", vol)
	if !a.Valid() || !b.Valid() || a.Same(b) || a.Same(local) {
		t.Fatal("different mounted server")
	}
}

// Fedora's default: /home is a btrfs subvolume, whose device number is
// anonymous (and a file's isn't the mount table's) and whose mount root
// isn't "/". Still the same disk every time. (Numbers from a Fedora 45 guest.)
func TestBackupLinuxBtrfsHome(t *testing.T) {
	vol := func(source string) string {
		if source == "/dev/vda2" {
			return "d751"
		}
		return ""
	}
	const opts = " rw - btrfs /dev/vda2 rw,seclabel,compress=zstd:1,subvolid=258,subvol=/home"
	home := linuxBackupMount("59 44 0:36 /home /home"+opts, "0:55", vol)
	if home.Kind != config.DestVolume || home.ID != "d751|/home" {
		t.Fatalf("btrfs /home: %+v", home)
	}
	top := linuxBackupMount("60 44 0:36 / /mnt/top rw - btrfs /dev/vda2 rw,subvolid=5,subvol=/", "0:38", vol)
	if top.ID != "d751" || top.Same(home) {
		t.Fatalf("btrfs top level: %+v", top)
	}
	for _, line := range []string{
		"61 44 0:36 /home/tester/x /mnt/b" + opts,                     // a folder bind-mounted, not the subvolume
		"62 44 0:38 /home /home rw - btrfs /dev/vdz9 rw,subvol=/home", // no disk known by that name
	} {
		if d := linuxBackupMount(line, "0:55", vol); d.Valid() {
			t.Fatalf("%s: %+v", line, d)
		}
	}

}

// The destination is the disk (its UUID, by the device the kernel says the
// file is on) or the server (the address the kernel connected to), never
// where it is mounted: a program renaming or moving its mount point, or
// binding the same disk somewhere else, makes no other destination, and
// naming a folder after the backup disk makes none at all. (Combined build:
// against candidate 2's linuxBackupMount(line, dev, uuid(source)).)
func TestBackupLinuxDestinationIgnoresWhereItIsMounted(t *testing.T) {
	uuid := func(source string) string {
		return map[string]string{"/dev/sda7": "disk-7", "/dev/sda9": "disk-9", "/dev/vda2": "d751"}[source]
	}
	want := linuxBackupMount("47 1 8:7 / /mnt/backup rw - ext4 /dev/sda7 rw", "8:7", uuid)
	if !want.Valid() {
		t.Fatal(want)
	}
	for _, at := range []string{"/media/u/Backup", "/home/u/.cache/x", `/mnt/my disk`, "/"} {
		if d := linuxBackupMount("51 1 8:7 / "+at+" rw - ext4 /dev/sda7 rw", "8:7", uuid); !d.Same(want) {
			t.Fatalf("mounted at %s: %+v, want %+v", at, d, want)
		}
	}
	// The same mount point text on another disk: not the backup disk.
	if d := linuxBackupMount("47 1 8:9 / /mnt/backup rw - ext4 /dev/sda9 rw", "8:9", uuid); !d.Valid() || d.Same(want) {
		t.Fatalf("another disk at the same mount point: %+v", d)
	}
	// A folder of the disk bound on its own, and a tmpfs named like the disk:
	// no destination at all.
	for _, line := range []string{
		"47 1 8:7 /home/u /mnt/backup rw - ext4 /dev/sda7 rw",
		"47 1 0:42 / /mnt/backup rw - tmpfs disk-7 rw",
	} {
		dev := strings.Fields(line)[2]
		if d := linuxBackupMount(line, dev, uuid); d.Valid() {
			t.Fatalf("%q taken as a destination: %+v", line, d)
		}
	}
	// Fedora's btrfs /home subvolume, mounted at two places: the same.
	const sub = " rw - btrfs /dev/vda2 rw,seclabel,compress=zstd:1,subvolid=258,subvol=/home"
	h1 := linuxBackupMount("59 44 0:36 /home /home"+sub, "0:55", uuid)
	h2 := linuxBackupMount("70 44 0:36 /home /mnt/h"+sub, "0:55", uuid)
	if h1.ID != "d751|/home" || !h1.Same(h2) {
		t.Fatalf("btrfs /home at two places: %+v %+v", h1, h2)
	}
	share := func(at string) config.BackupDest {
		return linuxBackupMount("60 1 0:50 / "+at+" rw - cifs //nas/backup rw,addr=10.0.0.1", "0:50", uuid)
	}
	if a, b := share("/mnt/nas"), share("/home/u/elsewhere"); !a.Valid() || !a.Same(b) {
		t.Fatalf("the same share mounted elsewhere: %+v %+v", a, b)
	}
}
