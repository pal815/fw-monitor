package gui

import (
	"fmt"
	"syscall"
	"unsafe"
)

const (
	wsOverlappedWindow = 0x00CF0000
	wsVisible          = 0x10000000
	wsChild            = 0x40000000
	wsBorder           = 0x00800000
	wsTabStop          = 0x00010000
	wsVScroll          = 0x00200000
	wsHScroll          = 0x00100000
	wsExClientEdge     = 0x00000200

	bsPushButton    = 0x00000000
	bsDefPushButton = 0x00000001
	bsAutoCheckBox  = 0x00000003
	bstChecked      = 1
	bstUnchecked    = 0
	bmGetCheck      = 0x00F0
	bmSetCheck      = 0x00F1

	esAutoHScroll = 0x0080

	ssLeft         = 0x00000000
	ssCenterImage  = 0x00000200
	ssEnEllipsis   = 0x00004000

	lvsReport        = 0x0001
	lvsSingleSel     = 0x0004
	lvsShowSelAlways = 0x0008

	lvsExFullRowSelect = 0x00000020
	lvsExGridLines     = 0x00000001
	lvsExDoubleBuffer  = 0x00010000

	lvmFirst                  = 0x1000
	lvmDeleteAllItems         = lvmFirst + 9
	lvmSetExtendedListViewSty = lvmFirst + 54
	lvmInsertColumnW          = lvmFirst + 97
	lvmDeleteColumn           = lvmFirst + 28
	lvmInsertItemW            = lvmFirst + 77
	lvmSetItemTextW           = lvmFirst + 116
	lvmEnsureVisible          = lvmFirst + 19

	lvcfFmt   = 0x0001
	lvcfWidth = 0x0002
	lvcfText  = 0x0004
	lvcfSub   = 0x0008
	lvcfmtL   = 0x0000

	lvifText  = 0x0001
	lvifParam = 0x0004

	wmDestroy    = 0x0002
	wmSize       = 0x0005
	wmSetFont    = 0x0030
	wmNotify     = 0x004E
	wmCommand    = 0x0111
	wmCtlColorSt = 0x0138
	wmSetRedraw  = 0x000B
	wmApp        = 0x8000

	bnClicked = 0
	enChange  = 0x0300

	nmDblClk uint32 = 0xFFFFFFFD // (uint32)(-3)

	colorWindow    = 5
	colorBtnFace   = 15
	swShow         = 5
	cwUseDefault   = ^uintptr(0x7fffffff) // int32(-2147483648)
	idcArrow       = 32512
	idiApplication = 32512

	mbYesNo          = 0x00000004
	mbOK             = 0x00000000
	mbIconInfo       = 0x00000040
	mbIconWarning    = 0x00000030
	mbIconError      = 0x00000010
	idYes            = 6

	iccListViewClasses = 0x00000001

	ofnOverwritePrompt = 0x00000002
	ofnPathMustExist   = 0x00000800
	ofnNoChangeDir     = 0x00000008

	gmemMoveable = 0x0002
	cfUnicodeTxt = 13

	defaultGuiFont = 17
	clearTypeQual  = 5
	fwNormal       = 400
)

var (
	user32DLL                    = syscall.NewLazyDLL("user32.dll")
	procRegisterClassExW         = user32DLL.NewProc("RegisterClassExW")
	procCreateWindowExW          = user32DLL.NewProc("CreateWindowExW")
	procDefWindowProcW           = user32DLL.NewProc("DefWindowProcW")
	procShowWindow               = user32DLL.NewProc("ShowWindow")
	procUpdateWindow             = user32DLL.NewProc("UpdateWindow")
	procGetMessageW              = user32DLL.NewProc("GetMessageW")
	procTranslateMessage         = user32DLL.NewProc("TranslateMessage")
	procDispatchMessageW         = user32DLL.NewProc("DispatchMessageW")
	procPostQuitMessage          = user32DLL.NewProc("PostQuitMessage")
	procPostMessageW             = user32DLL.NewProc("PostMessageW")
	procSendMessageW             = user32DLL.NewProc("SendMessageW")
	procMoveWindow               = user32DLL.NewProc("MoveWindow")
	procGetClientRect            = user32DLL.NewProc("GetClientRect")
	procEnableWindow             = user32DLL.NewProc("EnableWindow")
	procSetWindowTextW           = user32DLL.NewProc("SetWindowTextW")
	procGetWindowTextW           = user32DLL.NewProc("GetWindowTextW")
	procGetWindowTextLengthW     = user32DLL.NewProc("GetWindowTextLengthW")
	procMessageBoxW              = user32DLL.NewProc("MessageBoxW")
	procLoadCursorW              = user32DLL.NewProc("LoadCursorW")
	procLoadIconW                = user32DLL.NewProc("LoadIconW")
	procSetProcessDpiAwareCtx    = user32DLL.NewProc("SetProcessDpiAwarenessContext")
	procOpenClipboard            = user32DLL.NewProc("OpenClipboard")
	procEmptyClipboard           = user32DLL.NewProc("EmptyClipboard")
	procSetClipboardData         = user32DLL.NewProc("SetClipboardData")
	procCloseClipboard           = user32DLL.NewProc("CloseClipboard")

	kernel32DLL         = syscall.NewLazyDLL("kernel32.dll")
	procGetModuleHandle = kernel32DLL.NewProc("GetModuleHandleW")
	procGlobalAlloc     = kernel32DLL.NewProc("GlobalAlloc")
	procGlobalLock      = kernel32DLL.NewProc("GlobalLock")
	procGlobalUnlock    = kernel32DLL.NewProc("GlobalUnlock")
	procGlobalFree      = kernel32DLL.NewProc("GlobalFree")

	gdi32DLL             = syscall.NewLazyDLL("gdi32.dll")
	procCreateFontIndirectW = gdi32DLL.NewProc("CreateFontIndirectW")
	procDeleteObject     = gdi32DLL.NewProc("DeleteObject")
	procGetStockObject   = gdi32DLL.NewProc("GetStockObject")

	comctl32DLL                = syscall.NewLazyDLL("comctl32.dll")
	procInitCommonControlsEx   = comctl32DLL.NewProc("InitCommonControlsEx")

	comdlg32DLL         = syscall.NewLazyDLL("comdlg32.dll")
	procGetSaveFileName = comdlg32DLL.NewProc("GetSaveFileNameW")

	shell32DLL        = syscall.NewLazyDLL("shell32.dll")
	procShellExecuteW = shell32DLL.NewProc("ShellExecuteW")
)

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type point struct {
	X int32
	Y int32
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type rect struct {
	Left   int32
	Top    int32
	Right  int32
	Bottom int32
}

type lvColumnW struct {
	Mask       uint32
	Fmt        int32
	Cx         int32
	_          uint32
	PszText    *uint16
	CchTextMax int32
	ISubItem   int32
	IImage     int32
	IOrder     int32
	CxMin      int32
	CxDefault  int32
	CxIdeal    int32
	_          uint32
}

type lvItemW struct {
	Mask       uint32
	IItem      int32
	ISubItem   int32
	State      uint32
	StateMask  uint32
	_          uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
	IIndent    int32
	IGroupId   int32
	CColumns   uint32
	_          uint32
	PuColumns  uintptr
	PiColFmt   uintptr
	IGroup     int32
	_          uint32
}

type nmhdr struct {
	HwndFrom uintptr
	IdFrom   uintptr
	Code     uint32
	_        uint32
}

type nmItemActivate struct {
	Hdr       nmhdr
	IItem     int32
	ISubItem  int32
	UNewState uint32
	UOldState uint32
	UChanged  uint32
	PtAction  point
	_         uint32
	LParam    uintptr
	UKeyFlags uint32
	_         uint32
}

type initCommonControlsEx struct {
	DwSize uint32
	DwICC  uint32
}

type logFontW struct {
	LfHeight         int32
	LfWidth          int32
	LfEscapement     int32
	LfOrientation    int32
	LfWeight         int32
	LfItalic         byte
	LfUnderline      byte
	LfStrikeOut      byte
	LfCharSet        byte
	LfOutPrecision   byte
	LfClipPrecision  byte
	LfQuality        byte
	LfPitchAndFamily byte
	LfFaceName       [32]uint16
}

type openFileNameW struct {
	LStructSize       uint32
	_                 uint32
	HwndOwner         uintptr
	HInstance         uintptr
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	_                 uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	_                 uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
}

func utf16Ptr(s string) *uint16 {
	p, _ := syscall.UTF16PtrFromString(s)
	return p
}

func enablePerMonitorDPI() {
	if err := procSetProcessDpiAwareCtx.Find(); err != nil {
		return
	}
	// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4
	const perMonitorV2 = ^uintptr(3)
	_, _, _ = procSetProcessDpiAwareCtx.Call(perMonitorV2)
}

func initComCtl() {
	icc := initCommonControlsEx{
		DwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})),
		DwICC:  iccListViewClasses,
	}
	_, _, _ = procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icc)))
}

func createUIFont() uintptr {
	var lf logFontW
	lf.LfHeight = -14
	lf.LfWeight = fwNormal
	lf.LfQuality = clearTypeQual
	face, _ := syscall.UTF16FromString("Malgun Gothic")
	copy(lf.LfFaceName[:], face)
	h, _, _ := procCreateFontIndirectW.Call(uintptr(unsafe.Pointer(&lf)))
	if h == 0 {
		h, _, _ = procGetStockObject.Call(defaultGuiFont)
	}
	return h
}

func getWindowText(hwnd uintptr) string {
	length, _, _ := procGetWindowTextLengthW.Call(hwnd)
	if length == 0 {
		return ""
	}
	buf := make([]uint16, length+1)
	_, _, _ = procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return syscall.UTF16ToString(buf)
}

func setWindowText(hwnd uintptr, s string) {
	_, _, _ = procSetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(utf16Ptr(s))))
}

func showMessageBox(hwnd uintptr, title, text string, flags uint32) int {
	r, _, _ := procMessageBoxW.Call(
		hwnd,
		uintptr(unsafe.Pointer(utf16Ptr(text))),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		uintptr(flags),
	)
	return int(r)
}

func nativePtr(p uintptr) unsafe.Pointer {
	// Converts a Windows-allocated native address (e.g., GlobalLock, WM_NOTIFY lParam)
	// to unsafe.Pointer without pointing into Go-managed heap memory.
	return *(*unsafe.Pointer)(unsafe.Pointer(&p))
}

func setClipboardText(hwnd uintptr, text string) error {
	u16, err := syscall.UTF16FromString(text)
	if err != nil {
		return err
	}
	byteLen := uintptr(len(u16) * 2)
	hMem, _, _ := procGlobalAlloc.Call(gmemMoveable, byteLen)
	if hMem == 0 {
		return fmt.Errorf("GlobalAlloc failed")
	}
	ptr, _, _ := procGlobalLock.Call(hMem)
	if ptr == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("GlobalLock failed")
	}
	dst := unsafe.Slice((*uint16)(nativePtr(ptr)), len(u16))
	copy(dst, u16)
	_, _, _ = procGlobalUnlock.Call(hMem)

	ok, _, _ := procOpenClipboard.Call(hwnd)
	if ok == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("OpenClipboard failed")
	}
	defer procCloseClipboard.Call()

	_, _, _ = procEmptyClipboard.Call()
	r, _, _ := procSetClipboardData.Call(cfUnicodeTxt, hMem)
	if r == 0 {
		_, _, _ = procGlobalFree.Call(hMem)
		return fmt.Errorf("SetClipboardData failed")
	}
	return nil
}

func openFolder(dir string) {
	_, _, _ = procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr("open"))),
		uintptr(unsafe.Pointer(utf16Ptr(dir))),
		0,
		0,
		swShow,
	)
}

func saveCSVDialog(owner uintptr, defaultName string) (string, bool) {
	fileBuf := make([]uint16, 1024)
	if defaultName != "" {
		u16, _ := syscall.UTF16FromString(defaultName)
		copy(fileBuf, u16)
	}
	// Double-null-terminated filter string: "CSV 파일 (*.csv)\0*.csv\0모든 파일 (*.*)\0*.*\0\0"
	filterStr := "CSV 파일 (*.csv)\x00*.csv\x00모든 파일 (*.*)\x00*.*\x00\x00"
	filterU16 := utf16WithEmbeddedNulls(filterStr)

	ofn := openFileNameW{
		LStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		HwndOwner:   owner,
		LpstrFilter: &filterU16[0],
		LpstrFile:   &fileBuf[0],
		NMaxFile:    uint32(len(fileBuf)),
		LpstrTitle:  utf16Ptr("CSV 파일로 저장"),
		Flags:       ofnOverwritePrompt | ofnPathMustExist | ofnNoChangeDir,
		LpstrDefExt: utf16Ptr("csv"),
	}
	r, _, _ := procGetSaveFileName.Call(uintptr(unsafe.Pointer(&ofn)))
	if r == 0 {
		return "", false
	}
	return syscall.UTF16ToString(fileBuf), true
}

func utf16WithEmbeddedNulls(s string) []uint16 {
	out := make([]uint16, 0, len(s))
	for _, r := range s {
		out = append(out, uint16(r))
	}
	return out
}
