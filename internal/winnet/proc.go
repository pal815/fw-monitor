package winnet

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	tokenQuery                    = 0x0008
	tokenElevation                = 20
	processQueryLimitedInfo       = 0x1000
	swShowNormal            int32 = 1
	procCacheTTL                  = 15 * time.Second
)

var (
	advapi32DLL              = syscall.NewLazyDLL("advapi32.dll")
	procOpenProcessToken     = advapi32DLL.NewProc("OpenProcessToken")
	procGetTokenInformation  = advapi32DLL.NewProc("GetTokenInformation")

	kernel32DLL              = syscall.NewLazyDLL("kernel32.dll")
	procGetCurrentProcess    = kernel32DLL.NewProc("GetCurrentProcess")
	procOpenProcess          = kernel32DLL.NewProc("OpenProcess")
	procQueryFullProcImgName = kernel32DLL.NewProc("QueryFullProcessImageNameW")
	procCloseHandle          = kernel32DLL.NewProc("CloseHandle")

	shell32DLL        = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW = shell32DLL.NewProc("ShellExecuteW")
)

// IsAdmin reports whether the current process is running with elevated Administrator privileges.
func IsAdmin() bool {
	hProc, _, _ := procGetCurrentProcess.Call()
	if hProc == 0 {
		return false
	}
	var hToken uintptr
	r1, _, _ := procOpenProcessToken.Call(hProc, tokenQuery, uintptr(unsafe.Pointer(&hToken)))
	if r1 == 0 || hToken == 0 {
		return false
	}
	defer procCloseHandle.Call(hToken)

	var elevation uint32
	var retLen uint32
	r1, _, _ = procGetTokenInformation.Call(
		hToken,
		tokenElevation,
		uintptr(unsafe.Pointer(&elevation)),
		unsafe.Sizeof(elevation),
		uintptr(unsafe.Pointer(&retLen)),
	)
	if r1 == 0 {
		return false
	}
	return elevation != 0
}

// RelaunchAsAdmin starts a new elevated instance of the current executable via UAC ("runas").
func RelaunchAsAdmin(args string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	verbPtr, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	filePtr, err := syscall.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	dirPtr, err := syscall.UTF16PtrFromString(filepath.Dir(exe))
	if err != nil {
		return err
	}
	var argsPtr *uint16
	if args != "" {
		argsPtr, err = syscall.UTF16PtrFromString(args)
		if err != nil {
			return err
		}
	}

	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(filePtr)),
		uintptr(unsafe.Pointer(argsPtr)),
		uintptr(unsafe.Pointer(dirPtr)),
		uintptr(swShowNormal),
	)
	if r1 <= 32 {
		if callErr != nil && callErr != syscall.Errno(0) {
			return fmt.Errorf("ShellExecuteW failed (%d): %w", r1, callErr)
		}
		return fmt.Errorf("ShellExecuteW failed with code %d", r1)
	}
	return nil
}

type procCacheEntry struct {
	name      string
	path      string
	expiresAt time.Time
}

// ProcessResolver resolves Windows PIDs to process names and executable paths with caching.
type ProcessResolver struct {
	mu    sync.Mutex
	cache map[uint32]procCacheEntry
}

// NewProcessResolver creates a ProcessResolver with an initialized cache.
func NewProcessResolver() *ProcessResolver {
	return &ProcessResolver{
		cache: make(map[uint32]procCacheEntry),
	}
}

// Resolve returns the executable base name and full path for pid.
func (r *ProcessResolver) Resolve(pid uint32) (name string, fullPath string) {
	switch pid {
	case 0:
		return "System Idle", ""
	case 4:
		return "System", ""
	}

	now := time.Now()
	r.mu.Lock()
	if entry, ok := r.cache[pid]; ok && now.Before(entry.expiresAt) {
		r.mu.Unlock()
		return entry.name, entry.path
	}
	r.mu.Unlock()

	name, fullPath = queryProcessName(pid)
	ttl := procCacheTTL
	if fullPath == "" {
		name = fmt.Sprintf("PID:%d", pid)
		ttl = 3 * time.Second
	}

	r.mu.Lock()
	if len(r.cache) > 4096 {
		for k, v := range r.cache {
			if now.After(v.expiresAt) {
				delete(r.cache, k)
			}
		}
	}
	r.cache[pid] = procCacheEntry{
		name:      name,
		path:      fullPath,
		expiresAt: now.Add(ttl),
	}
	r.mu.Unlock()
	return name, fullPath
}

func queryProcessName(pid uint32) (string, string) {
	hProc, _, _ := procOpenProcess.Call(processQueryLimitedInfo, 0, uintptr(pid))
	if hProc == 0 {
		return "", ""
	}
	defer procCloseHandle.Call(hProc)

	buf := make([]uint16, 1024)
	size := uint32(len(buf))
	r1, _, _ := procQueryFullProcImgName.Call(
		hProc,
		0,
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
	)
	if r1 == 0 || size == 0 {
		return "", ""
	}
	fullPath := syscall.UTF16ToString(buf[:size])
	return filepath.Base(fullPath), fullPath
}
