package winsec

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestAuditACLReadFailure(t *testing.T) {
	if _, err := auditACL(nil, false, windows.ERROR_ACCESS_DENIED); err != windows.ERROR_ACCESS_DENIED {
		t.Fatal("read failure mistaken for missing ACL")
	}
	if a, err := auditACL(nil, false, windows.ERROR_OBJECT_NOT_FOUND); a != nil || err != nil {
		t.Fatal("missing ACL should be empty")
	}
}

func TestEmptyACL(t *testing.T) {
	a := EmptyACL()
	b := (*[8]byte)(unsafe.Pointer(a))
	if b[0] != 2 || *(*uint16)(unsafe.Pointer(&b[2])) != 8 || aclAceCount(a) != 0 {
		t.Fatalf("bad empty ACL header: % x", b[:])
	}
}
