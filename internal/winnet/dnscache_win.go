package winnet

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"fw-monitor/internal/model"
)

const (
	dnsTypeA            uint16 = 1
	dnsTypeAAAA         uint16 = 28
	dnsQueryNoWireQuery uint32 = 0x00000010
	dnsFreeFlat         uintptr = 0
	dnsFreeRecordList   uintptr = 1
)

var (
	dnsapiDLL               = syscall.NewLazyDLL("dnsapi.dll")
	procDnsGetCacheDataTbl  = dnsapiDLL.NewProc("DnsGetCacheDataTable")
	procDnsQueryW           = dnsapiDLL.NewProc("DnsQuery_W")
	procDnsRecordListFree   = dnsapiDLL.NewProc("DnsRecordListFree")
	procDnsFree             = dnsapiDLL.NewProc("DnsFree")
)

type dnsCacheEntry struct {
	PNext       uintptr
	PszName     *uint16
	WType       uint16
	WDataLength uint16
	DwFlags     uint32
}

type dnsRecordHeader struct {
	PNext       uintptr
	PName       *uint16
	WType       uint16
	WDataLength uint16
	Flags       uint32
	DwTtl       uint32
	DwReserved  uint32
}

func nativePtr(p uintptr) unsafe.Pointer {
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func readUTF16CString(ptr *uint16) string {
	if ptr == nil {
		return ""
	}
	s := unsafe.Slice(ptr, 512)
	n := 0
	for n < len(s) && s[n] != 0 {
		n++
	}
	return syscall.UTF16ToString(s[:n])
}

// LoadHostsFile parses the Windows hosts file and returns an IP -> hostname map.
func LoadHostsFile() map[string]string {
	out := make(map[string]string)
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	hostsPath := filepath.Join(sysRoot, "System32", "drivers", "etc", "hosts")
	f, err := os.Open(hostsPath)
	if err != nil {
		return out
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		if model.IsAlwaysIgnoredIP(ip) {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		host := strings.TrimSuffix(strings.TrimSpace(fields[1]), ".")
		if host != "" {
			out[ip.String()] = host
		}
	}
	return out
}

// ReadWindowsDNSCache reads cached A/AAAA records from the local Windows DNS Client cache
// using DNS_QUERY_NO_WIRE_QUERY (zero network traffic).
func ReadWindowsDNSCache() map[string]string {
	out := make(map[string]string)
	if err := procDnsGetCacheDataTbl.Find(); err != nil {
		return out
	}
	if err := procDnsQueryW.Find(); err != nil {
		return out
	}

	var head uintptr
	r1, _, _ := procDnsGetCacheDataTbl.Call(uintptr(unsafe.Pointer(&head)))
	if r1 == 0 || head == 0 {
		return out
	}

	type cacheItem struct {
		name  string
		wType uint16
	}
	var items []cacheItem
	seen := make(map[cacheItem]struct{})

	cur := head
	for cur != 0 {
		entry := (*dnsCacheEntry)(nativePtr(cur))
		next := entry.PNext
		var name string
		if entry.PszName != nil {
			name = strings.TrimSuffix(strings.TrimSpace(readUTF16CString(entry.PszName)), ".")
			_, _, _ = procDnsFree.Call(uintptr(unsafe.Pointer(entry.PszName)), dnsFreeFlat)
		}
		wType := entry.WType
		_, _, _ = procDnsFree.Call(cur, dnsFreeFlat)

		if name != "" && (wType == dnsTypeA || wType == dnsTypeAAAA) {
			it := cacheItem{name: name, wType: wType}
			if _, ok := seen[it]; !ok {
				seen[it] = struct{}{}
				items = append(items, it)
			}
		}
		cur = next
	}

	for _, it := range items {
		namePtr, err := syscall.UTF16PtrFromString(it.name)
		if err != nil {
			continue
		}
		var pRec uintptr
		status, _, _ := procDnsQueryW.Call(
			uintptr(unsafe.Pointer(namePtr)),
			uintptr(it.wType),
			uintptr(dnsQueryNoWireQuery),
			0,
			uintptr(unsafe.Pointer(&pRec)),
			0,
		)
		if status != 0 || pRec == 0 {
			continue
		}

		recPtr := pRec
		hdrSize := unsafe.Sizeof(dnsRecordHeader{})
		for recPtr != 0 {
			rec := (*dnsRecordHeader)(nativePtr(recPtr))
			switch rec.WType {
			case dnsTypeA:
				b := (*[4]byte)(nativePtr(recPtr + hdrSize))
				ip := net.IPv4(b[0], b[1], b[2], b[3])
				if !model.IsAlwaysIgnoredIP(ip) {
					out[ip.String()] = it.name
				}
			case dnsTypeAAAA:
				b := (*[16]byte)(nativePtr(recPtr + hdrSize))
				ip := make(net.IP, 16)
				copy(ip, b[:])
				if ip4 := ip.To4(); ip4 != nil {
					ip = ip4
				}
				if !model.IsAlwaysIgnoredIP(ip) {
					out[ip.String()] = it.name
				}
			}
			recPtr = rec.PNext
		}
		_, _, _ = procDnsRecordListFree.Call(pRec, dnsFreeRecordList)
	}
	return out
}
