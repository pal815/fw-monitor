package winnet

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

const (
	afINET               uint32 = 2
	afINET6              uint32 = 23
	tcpTableOwnerPIDAll  uint32 = 5
	errInsufficientBuf          = 122
	TCPStateSynSent      uint32 = 3
)

var (
	iphlpapiDLL             = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapiDLL.NewProc("GetExtendedTcpTable")
)

type mibTCPRowOwnerPID struct {
	State      uint32
	LocalAddr  [4]byte
	LocalPort  uint32
	RemoteAddr [4]byte
	RemotePort uint32
	OwningPid  uint32
}

type mibTCP6RowOwnerPID struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

// TCPEntry represents an active TCP socket entry from the Windows TCP table.
type TCPEntry struct {
	IsIPv6     bool
	State      uint32
	LocalIP    string
	LocalPort  uint16
	RemoteIP   string
	RemotePort uint16
	PID        uint32
}

func ntohsDWORD(v uint32) uint16 {
	p := uint16(v & 0xFFFF)
	return (p&0xFF)<<8 | (p>>8)&0xFF
}

// SnapshotTCP returns all current IPv4 and IPv6 TCP socket entries with owning PIDs.
func SnapshotTCP() ([]TCPEntry, error) {
	v4, err4 := snapshotTCPFamily(afINET)
	v6, err6 := snapshotTCPFamily(afINET6)
	if err4 != nil && err6 != nil {
		return nil, err4
	}
	entries := make([]TCPEntry, 0, len(v4)+len(v6))
	entries = append(entries, v4...)
	entries = append(entries, v6...)
	return entries, nil
}

func snapshotTCPFamily(af uint32) ([]TCPEntry, error) {
	var size uint32
	r1, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(tcpTableOwnerPIDAll),
		0,
	)
	if r1 != 0 && r1 != errInsufficientBuf {
		return nil, fmt.Errorf("GetExtendedTcpTable(af=%d) size query failed: %d", af, r1)
	}
	if size < 4 {
		return nil, nil
	}

	buf := make([]byte, size)
	r1, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		uintptr(af),
		uintptr(tcpTableOwnerPIDAll),
		0,
	)
	if r1 == errInsufficientBuf {
		buf = make([]byte, size)
		r1, _, _ = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			uintptr(af),
			uintptr(tcpTableOwnerPIDAll),
			0,
		)
	}
	if r1 != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable(af=%d) failed: %d", af, r1)
	}

	count := *(*uint32)(unsafe.Pointer(&buf[0]))
	if count == 0 {
		return nil, nil
	}

	if af == afINET {
		rowSize := int(unsafe.Sizeof(mibTCPRowOwnerPID{}))
		if len(buf) < 4+int(count)*rowSize {
			count = uint32((len(buf) - 4) / rowSize)
		}
		rows := unsafe.Slice((*mibTCPRowOwnerPID)(unsafe.Pointer(&buf[4])), count)
		out := make([]TCPEntry, 0, len(rows))
		for _, r := range rows {
			out = append(out, TCPEntry{
				IsIPv6:     false,
				State:      r.State,
				LocalIP:    net.IPv4(r.LocalAddr[0], r.LocalAddr[1], r.LocalAddr[2], r.LocalAddr[3]).String(),
				LocalPort:  ntohsDWORD(r.LocalPort),
				RemoteIP:   net.IPv4(r.RemoteAddr[0], r.RemoteAddr[1], r.RemoteAddr[2], r.RemoteAddr[3]).String(),
				RemotePort: ntohsDWORD(r.RemotePort),
				PID:        r.OwningPid,
			})
		}
		return out, nil
	}

	rowSize := int(unsafe.Sizeof(mibTCP6RowOwnerPID{}))
	if len(buf) < 4+int(count)*rowSize {
		count = uint32((len(buf) - 4) / rowSize)
	}
	rows := unsafe.Slice((*mibTCP6RowOwnerPID)(unsafe.Pointer(&buf[4])), count)
	out := make([]TCPEntry, 0, len(rows))
	for _, r := range rows {
		lip := make(net.IP, 16)
		rip := make(net.IP, 16)
		copy(lip, r.LocalAddr[:])
		copy(rip, r.RemoteAddr[:])
		out = append(out, TCPEntry{
			IsIPv6:     true,
			State:      r.State,
			LocalIP:    lip.String(),
			LocalPort:  ntohsDWORD(r.LocalPort),
			RemoteIP:   rip.String(),
			RemotePort: ntohsDWORD(r.RemotePort),
			PID:        r.OwningPid,
		})
	}
	return out, nil
}

// LookupOwner finds the owning PID for the given TCP 4-tuple.
func LookupOwner(localIP string, localPort uint16, remoteIP string, remotePort uint16) (uint32, bool) {
	entries, err := SnapshotTCP()
	if err != nil {
		return 0, false
	}
	for _, e := range entries {
		if e.LocalPort == localPort && e.RemotePort == remotePort &&
			e.LocalIP == localIP && e.RemoteIP == remoteIP {
			return e.PID, true
		}
	}
	for _, e := range entries {
		if e.LocalPort == localPort && e.RemotePort == remotePort && e.RemoteIP == remoteIP {
			return e.PID, true
		}
	}
	return 0, false
}
