package winnet

import (
	"os"
	"strings"
	"testing"
	"unsafe"
)

func TestStructSizes(t *testing.T) {
	if got := unsafe.Sizeof(mibTCPRowOwnerPID{}); got != 24 {
		t.Fatalf("mibTCPRowOwnerPID size = %d, want 24", got)
	}
	if got := unsafe.Sizeof(mibTCP6RowOwnerPID{}); got != 56 {
		t.Fatalf("mibTCP6RowOwnerPID size = %d, want 56", got)
	}
}

func TestNtohsDWORD(t *testing.T) {
	// Port 443 = 0x01BB; in network byte order inside DWORD low 16 bits -> 0xBB01
	if got := ntohsDWORD(0x1234BB01); got != 443 {
		t.Fatalf("ntohsDWORD = %d, want 443", got)
	}
	if got := ntohsDWORD(0x00005000); got != 80 {
		t.Fatalf("ntohsDWORD = %d, want 80", got)
	}
}

func TestProcessResolverSelf(t *testing.T) {
	r := NewProcessResolver()
	name, fullPath := r.Resolve(uint32(os.Getpid()))
	if name == "" || strings.HasPrefix(name, "PID:") {
		t.Fatalf("failed to resolve self process name: name=%q path=%q", name, fullPath)
	}
	if fullPath == "" {
		t.Fatal("expected non-empty fullPath for current process")
	}
}

func TestSnapshotTCP(t *testing.T) {
	entries, err := SnapshotTCP()
	if err != nil {
		t.Fatalf("SnapshotTCP failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected at least 1 TCP entry on Windows host")
	}
}
