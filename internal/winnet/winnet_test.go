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
	if got := unsafe.Sizeof(dnsCacheEntry{}); got != 24 {
		t.Fatalf("dnsCacheEntry size = %d, want 24", got)
	}
	if got := unsafe.Sizeof(dnsRecordHeader{}); got != 32 {
		t.Fatalf("dnsRecordHeader size = %d, want 32", got)
	}
}

func TestLoadHostsAndWindowsDNSCache(t *testing.T) {
	hosts := LoadHostsFile()
	if hosts == nil {
		t.Fatal("LoadHostsFile returned nil")
	}
	cache := ReadWindowsDNSCache()
	if cache == nil {
		t.Fatal("ReadWindowsDNSCache returned nil")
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

func TestParseDisplayDNSOutput(t *testing.T) {
	sample := `
Windows IP 구성

    edge.microsoft.com
    ----------------------------------------
    레코드 이름 . . . . . . . . . : edge.microsoft.com
    레코드 종류 . . . . . . . . . : 5
    TTL(Time To Live) . . . . . . : 120
    데이터 길이 . . . . . . . . . : 8
    섹션  . . . . . . . . . . . . : 응답
    CNAME 레코드  . . . . . . . . : edge.microsoft.com.edgesuite.net

    A(호스트) 레코드. . . . . . . : 13.107.21.200

    api.github.com
    ----------------------------------------
    Record Name . . . . . : api.github.com
    Record Type . . . . . : 1
    Time To Live  . . . . : 60
    Data Length . . . . . : 4
    Section . . . . . . . : Answer
    A (Host) Record . . . : 140.82.114.6

    ipv6.example.com
    ----------------------------------------
    Record Name . . . . . : ipv6.example.com
    AAAA Record . . . . . : 2606:2800:220:1:248:1893:25c8:1946
`
	got := ParseDisplayDNSOutput(sample)
	if got["13.107.21.200"] != "edge.microsoft.com" {
		t.Fatalf("Korean IPv4 parse failed: %+v", got)
	}
	if got["140.82.114.6"] != "api.github.com" {
		t.Fatalf("English IPv4 parse failed: %+v", got)
	}
	if got["2606:2800:220:1:248:1893:25c8:1946"] != "ipv6.example.com" {
		t.Fatalf("IPv6 parse failed: %+v", got)
	}
}
