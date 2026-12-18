package gui

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"fw-monitor/internal/browserext"
	"fw-monitor/internal/logger"
	"fw-monitor/internal/model"
	"fw-monitor/internal/monitor"
	"fw-monitor/internal/winnet"
)

const (
	wmAppEvent  = wmApp + 1
	wmAppStatus = wmApp + 2
	wmAppDomain = wmApp + 3

	idBtnStart       = 101
	idBtnStop        = 102
	idBtnViewLive    = 103
	idBtnViewSummary = 104
	idBtnExport      = 105
	idBtnOpenLogs    = 106
	idBtnClear       = 107
	idBtnRelaunch    = 108
	idBtnDiag        = 109
	idBtnExt         = 110

	idEditFilter  = 201
	idChkExclPriv = 202
	idChkInclDNS  = 203
	idChkAutoScrl = 204
	idChkPTR      = 205
	idListView    = 301
	idLabelStatus = 401
	idLabelFilter = 402
)

type domainUpdate struct {
	ip     string
	domain string
}

type viewMode int

const (
	viewLive viewMode = iota
	viewSummary
)

// Options configures the Windows GUI application.
type Options struct {
	SynTimeout  time.Duration
	NoUACPrompt bool
	BaseDir     string
}

type appState struct {
	opts    Options
	isAdmin bool
	baseDir string
	logsDir string

	hwnd           uintptr
	font           uintptr
	btnStart       uintptr
	btnStop        uintptr
	btnViewLive    uintptr
	btnViewSummary uintptr
	btnExport      uintptr
	btnOpenLogs    uintptr
	btnClear       uintptr
	btnDiag        uintptr
	btnExt         uintptr
	btnRelaunch    uintptr
	lblFilter      uintptr
	editFilter     uintptr
	chkExclPriv    uintptr
	chkInclDNS     uintptr
	chkPTR         uintptr
	chkAutoScrl    uintptr
	listView       uintptr
	lblStatus      uintptr

	engine  *monitor.Engine
	autoCSV *logger.AutoCSVLogger

	pendingMu      sync.Mutex
	pendingEvents  []model.BlockEvent
	pendingDomains []domainUpdate
	pendingStatus  string

	mode           viewMode
	colCount       int
	filterText     string
	autoScroll     bool
	events         []model.BlockEvent
	summaryMap     map[model.SummaryKey]*model.SummaryEntry
	visibleLive    []model.BlockEvent
	visibleSummary []model.SummaryEntry
	engineStatus   string
	clipNotice     string
}

// Run launches the Win32 GUI message loop on the current OS thread.
func Run(opts Options) error {
	// Win32 HWND ownership and message loops are thread-affine.
	runtime.LockOSThread()
	enablePerMonitorDPI()
	initComCtl()

	isAdmin := winnet.IsAdmin()
	if !isAdmin && !opts.NoUACPrompt {
		ans := showMessageBox(
			0,
			"관리자 권한 필요",
			"사내 방화벽 차단(Raw Socket / DPI / DNS)을 전체 감지하려면 관리자 권한이 필요합니다.\n\n지금 관리자 권한으로 다시 실행할까요?",
			mbYesNo|mbIconInfo,
		)
		if ans == idYes {
			if err := winnet.RelaunchAsAdmin(""); err == nil {
				return nil
			}
		}
	}

	baseDir := opts.BaseDir
	if baseDir == "" {
		if exe, err := os.Executable(); err == nil {
			baseDir = filepath.Dir(exe)
		} else {
			baseDir, _ = os.Getwd()
		}
	}

	app := &appState{
		opts:       opts,
		isAdmin:    isAdmin,
		baseDir:    baseDir,
		logsDir:    filepath.Join(baseDir, "logs"),
		mode:       viewLive,
		autoScroll: true,
		summaryMap: make(map[model.SummaryKey]*model.SummaryEntry),
	}

	app.engine = monitor.NewEngine(monitor.Config{
		SynTimeout:       opts.SynTimeout,
		ExcludePrivate:   false,
		IncludeDNS:       true,
		EnablePTR:        true,
		OnEvent:          app.enqueueEvent,
		OnStatus:         app.enqueueStatus,
		OnDomainResolved: app.enqueueDomainUpdate,
	})
	app.engineStatus = app.engine.StatusText()

	hInst, _, _ := procGetModuleHandle.Call(0)
	clsName := utf16Ptr("FWMonitorMainWindow")
	cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
	icon, _, _ := procLoadIconW.Call(0, idiApplication)

	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   syscall.NewCallback(app.wndProc),
		HInstance:     hInst,
		HIcon:         icon,
		HCursor:       cursor,
		HbrBackground: colorBtnFace + 1,
		LpszClassName: clsName,
		HIconSm:       icon,
	}
	atom, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	if atom == 0 {
		return fmt.Errorf("RegisterClassExW failed: %w", err)
	}

	title := "사내 방화벽 차단 IP 모니터 (FW-Monitor)"
	if isAdmin {
		title += " [관리자]"
	} else {
		title += " [제한 모드: 관리자 권한 없음]"
	}

	hwnd, _, err := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsName)),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		wsOverlappedWindow|wsVisible,
		cwUseDefault,
		cwUseDefault,
		1200,
		720,
		0,
		0,
		hInst,
		0,
	)
	if hwnd == 0 {
		return fmt.Errorf("CreateWindowExW failed: %w", err)
	}
	app.hwnd = hwnd

	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procUpdateWindow.Call(hwnd)

	// Start monitoring automatically on launch.
	app.startMonitoring()

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
	return nil
}

func (a *appState) enqueueEvent(ev model.BlockEvent) {
	a.pendingMu.Lock()
	a.pendingEvents = append(a.pendingEvents, ev)
	hwnd := a.hwnd
	a.pendingMu.Unlock()

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmAppEvent, 0, 0)
	}
}

func (a *appState) enqueueStatus(status string) {
	a.pendingMu.Lock()
	a.pendingStatus = status
	hwnd := a.hwnd
	a.pendingMu.Unlock()

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmAppStatus, 0, 0)
	}
}

func (a *appState) enqueueDomainUpdate(ip string, domain string) {
	if ip == "" || domain == "" {
		return
	}
	a.pendingMu.Lock()
	a.pendingDomains = append(a.pendingDomains, domainUpdate{ip: ip, domain: domain})
	hwnd := a.hwnd
	a.pendingMu.Unlock()

	if hwnd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmAppDomain, 0, 0)
	}
}

func (a *appState) wndProc(hwnd uintptr, message uint32, wParam uintptr, lParam uintptr) uintptr {
	switch message {
	case 0x0001: // WM_CREATE
		a.hwnd = hwnd
		a.createControls(hwnd)
		a.layoutControls(hwnd)
		return 0

	case wmSize:
		a.layoutControls(hwnd)
		return 0

	case wmCommand:
		id := int(wParam & 0xFFFF)
		code := int((wParam >> 16) & 0xFFFF)
		a.handleCommand(id, code)
		return 0

	case wmNotify:
		a.handleNotify(lParam)
		return 0

	case wmAppEvent:
		a.drainPendingEvents()
		return 0

	case wmAppDomain:
		a.drainPendingDomains()
		return 0

	case wmAppStatus:
		a.pendingMu.Lock()
		if a.pendingStatus != "" {
			a.engineStatus = a.pendingStatus
		}
		a.pendingMu.Unlock()
		a.updateStatusBar()
		return 0

	case wmDestroy:
		a.stopMonitoring()
		if a.font != 0 {
			_, _, _ = procDeleteObject.Call(a.font)
			a.font = 0
		}
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
	return ret
}

func (a *appState) createControls(hwnd uintptr) {
	hInst, _, _ := procGetModuleHandle.Call(0)
	a.font = createUIFont()

	makeBtn := func(id uintptr, text string, def bool) uintptr {
		style := uintptr(wsChild | wsVisible | wsTabStop | bsPushButton)
		if def {
			style |= bsDefPushButton
		}
		h, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(utf16Ptr("BUTTON"))),
			uintptr(unsafe.Pointer(utf16Ptr(text))),
			style,
			0, 0, 100, 28,
			hwnd, id, hInst, 0,
		)
		_, _, _ = procSendMessageW.Call(h, wmSetFont, a.font, 1)
		return h
	}

	makeCheck := func(id uintptr, text string, checked bool) uintptr {
		h, _, _ := procCreateWindowExW.Call(
			0,
			uintptr(unsafe.Pointer(utf16Ptr("BUTTON"))),
			uintptr(unsafe.Pointer(utf16Ptr(text))),
			wsChild|wsVisible|wsTabStop|bsAutoCheckBox,
			0, 0, 150, 24,
			hwnd, id, hInst, 0,
		)
		_, _, _ = procSendMessageW.Call(h, wmSetFont, a.font, 1)
		if checked {
			_, _, _ = procSendMessageW.Call(h, bmSetCheck, bstChecked, 0)
		}
		return h
	}

	a.btnStart = makeBtn(idBtnStart, "모니터링 시작", true)
	a.btnStop = makeBtn(idBtnStop, "중지", false)
	a.btnViewLive = makeBtn(idBtnViewLive, "[●] 실시간 로그", false)
	a.btnViewSummary = makeBtn(idBtnViewSummary, "방화벽 신청용 요약", false)
	a.btnExport = makeBtn(idBtnExport, "CSV 내보내기", false)
	a.btnOpenLogs = makeBtn(idBtnOpenLogs, "로그 폴더 열기", false)
	a.btnClear = makeBtn(idBtnClear, "목록 지우기", false)
	a.btnExt = makeBtn(idBtnExt, "브라우저 확장", false)
	a.btnDiag = makeBtn(idBtnDiag, "진단", false)
	if !a.isAdmin {
		a.btnRelaunch = makeBtn(idBtnRelaunch, "관리자 권한 재실행", false)
	}

	a.lblFilter, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr("STATIC"))),
		uintptr(unsafe.Pointer(utf16Ptr("검색 필터:"))),
		wsChild|wsVisible|ssLeft|ssCenterImage,
		0, 0, 75, 24,
		hwnd, idLabelFilter, hInst, 0,
	)
	_, _, _ = procSendMessageW.Call(a.lblFilter, wmSetFont, a.font, 1)

	a.editFilter, _, _ = procCreateWindowExW.Call(
		wsExClientEdge,
		uintptr(unsafe.Pointer(utf16Ptr("EDIT"))),
		0,
		wsChild|wsVisible|wsTabStop|esAutoHScroll,
		0, 0, 260, 24,
		hwnd, idEditFilter, hInst, 0,
	)
	_, _, _ = procSendMessageW.Call(a.editFilter, wmSetFont, a.font, 1)

	a.chkExclPriv = makeCheck(idChkExclPriv, "사설 IP 제외 (10/172.16/192.168)", false)
	a.chkInclDNS = makeCheck(idChkInclDNS, "DNS 차단 포함", true)
	a.chkPTR = makeCheck(idChkPTR, "역조회(PTR) 사용", true)
	a.chkAutoScrl = makeCheck(idChkAutoScrl, "자동 스크롤", true)

	a.listView, _, _ = procCreateWindowExW.Call(
		wsExClientEdge,
		uintptr(unsafe.Pointer(utf16Ptr("SysListView32"))),
		0,
		wsChild|wsVisible|wsTabStop|lvsReport|lvsSingleSel|lvsShowSelAlways,
		0, 0, 800, 500,
		hwnd, idListView, hInst, 0,
	)
	_, _, _ = procSendMessageW.Call(a.listView, wmSetFont, a.font, 1)
	extStyle := uintptr(lvsExFullRowSelect | lvsExGridLines | lvsExDoubleBuffer)
	_, _, _ = procSendMessageW.Call(a.listView, lvmSetExtendedListViewSty, extStyle, extStyle)

	a.lblStatus, _, _ = procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr("STATIC"))),
		uintptr(unsafe.Pointer(utf16Ptr("준비 중..."))),
		wsChild|wsVisible|ssLeft|ssCenterImage|ssEnEllipsis,
		0, 0, 800, 24,
		hwnd, idLabelStatus, hInst, 0,
	)
	_, _, _ = procSendMessageW.Call(a.lblStatus, wmSetFont, a.font, 1)

	a.setupColumns()
	a.syncButtons()
	a.updateStatusBar()
}

func (a *appState) layoutControls(hwnd uintptr) {
	var rc rect
	_, _, _ = procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))
	w := rc.Right - rc.Left
	h := rc.Bottom - rc.Top
	if w < 300 || h < 200 {
		return
	}

	const pad = int32(10)
	const row1Y = int32(10)
	const rowH = int32(30)
	const row2Y = int32(48)
	const row2H = int32(25)
	const statusH = int32(26)

	x := pad
	placeBtn := func(ctrl uintptr, width int32) {
		if ctrl == 0 {
			return
		}
		_, _, _ = procMoveWindow.Call(ctrl, uintptr(x), uintptr(row1Y), uintptr(width), uintptr(rowH), 1)
		x += width + 6
	}
	placeBtn(a.btnStart, 105)
	placeBtn(a.btnStop, 62)
	placeBtn(a.btnViewLive, 116)
	placeBtn(a.btnViewSummary, 140)
	placeBtn(a.btnExport, 100)
	placeBtn(a.btnOpenLogs, 92)
	placeBtn(a.btnClear, 92)
	placeBtn(a.btnExt, 102)
	placeBtn(a.btnDiag, 62)
	if a.btnRelaunch != 0 {
		placeBtn(a.btnRelaunch, 142)
	}

	x2 := pad
	_, _, _ = procMoveWindow.Call(a.lblFilter, uintptr(x2), uintptr(row2Y), 72, uintptr(row2H), 1)
	x2 += 76
	_, _, _ = procMoveWindow.Call(a.editFilter, uintptr(x2), uintptr(row2Y), 220, uintptr(row2H), 1)
	x2 += 232
	_, _, _ = procMoveWindow.Call(a.chkExclPriv, uintptr(x2), uintptr(row2Y), 240, uintptr(row2H), 1)
	x2 += 248
	_, _, _ = procMoveWindow.Call(a.chkInclDNS, uintptr(x2), uintptr(row2Y), 122, uintptr(row2H), 1)
	x2 += 130
	_, _, _ = procMoveWindow.Call(a.chkPTR, uintptr(x2), uintptr(row2Y), 138, uintptr(row2H), 1)
	x2 += 146
	_, _, _ = procMoveWindow.Call(a.chkAutoScrl, uintptr(x2), uintptr(row2Y), 105, uintptr(row2H), 1)

	listY := row2Y + row2H + 8
	listH := h - listY - statusH - 12
	if listH < 80 {
		listH = 80
	}
	_, _, _ = procMoveWindow.Call(a.listView, uintptr(pad), uintptr(listY), uintptr(w-pad*2), uintptr(listH), 1)

	statusY := h - statusH - 4
	_, _, _ = procMoveWindow.Call(a.lblStatus, uintptr(pad), uintptr(statusY), uintptr(w-pad*2), uintptr(statusH), 1)
}

func (a *appState) handleCommand(id int, code int) {
	switch id {
	case idBtnStart:
		a.startMonitoring()
	case idBtnStop:
		a.stopMonitoring()
	case idBtnViewLive:
		if a.mode != viewLive {
			a.mode = viewLive
			a.syncButtons()
			a.setupColumns()
			a.rebuildList()
		}
	case idBtnViewSummary:
		if a.mode != viewSummary {
			a.mode = viewSummary
			a.syncButtons()
			a.setupColumns()
			a.rebuildList()
		}
	case idBtnExport:
		a.exportCurrentViewCSV()
	case idBtnOpenLogs:
		_ = os.MkdirAll(a.logsDir, 0o755)
		openFolder(a.logsDir)
	case idBtnClear:
		a.events = nil
		a.summaryMap = make(map[model.SummaryKey]*model.SummaryEntry)
		a.visibleLive = nil
		a.visibleSummary = nil
		_, _, _ = procSendMessageW.Call(a.listView, lvmDeleteAllItems, 0, 0)
		a.clipNotice = ""
		a.updateStatusBar()
	case idBtnDiag:
		a.showDiagnostics()
	case idBtnExt:
		a.installBrowserExtension()
	case idBtnRelaunch:
		if err := winnet.RelaunchAsAdmin(""); err == nil {
			a.stopMonitoring()
			_, _, _ = procPostQuitMessage.Call(0)
		} else {
			showMessageBox(a.hwnd, "재실행 실패", "관리자 권한으로 재실행하지 못했습니다: "+err.Error(), mbOK|mbIconWarning)
		}
	case idEditFilter:
		if code == enChange {
			a.filterText = strings.ToLower(strings.TrimSpace(getWindowText(a.editFilter)))
			a.rebuildList()
		}
	case idChkExclPriv:
		checked, _, _ := procSendMessageW.Call(a.chkExclPriv, bmGetCheck, 0, 0)
		a.engine.SetExcludePrivate(checked == bstChecked)
	case idChkInclDNS:
		checked, _, _ := procSendMessageW.Call(a.chkInclDNS, bmGetCheck, 0, 0)
		a.engine.SetIncludeDNS(checked == bstChecked)
	case idChkPTR:
		checked, _, _ := procSendMessageW.Call(a.chkPTR, bmGetCheck, 0, 0)
		a.engine.SetEnablePTR(checked == bstChecked)
	case idChkAutoScrl:
		checked, _, _ := procSendMessageW.Call(a.chkAutoScrl, bmGetCheck, 0, 0)
		a.autoScroll = (checked == bstChecked)
	}
}

func (a *appState) handleNotify(lParam uintptr) {
	hdr := (*nmhdr)(nativePtr(lParam))
	if hdr.HwndFrom != a.listView || hdr.Code != nmDblClk {
		return
	}
	act := (*nmItemActivate)(nativePtr(lParam))
	idx := int(act.IItem)
	if idx < 0 {
		return
	}

	var ip string
	var port uint16
	var domain string
	if a.mode == viewLive {
		if idx >= len(a.visibleLive) {
			return
		}
		ev := a.visibleLive[idx]
		ip, port, domain = ev.DstIP, ev.DstPort, ev.Domain
	} else {
		if idx >= len(a.visibleSummary) {
			return
		}
		s := a.visibleSummary[idx]
		ip, port, domain = s.DstIP, s.DstPort, s.Domain
	}

	clipText := fmt.Sprintf("%s:%d", ip, port)
	if domain != "" {
		clipText = fmt.Sprintf("%s:%d (%s)", ip, port, domain)
	}
	if err := setClipboardText(a.hwnd, clipText); err == nil {
		a.clipNotice = "클립보드에 복사됨: " + clipText
		a.updateStatusBar()
	}
}

func (a *appState) startMonitoring() {
	if a.engine.IsRunning() {
		return
	}
	if a.autoCSV == nil {
		l, err := logger.NewAutoCSVLogger(a.baseDir)
		if err != nil {
			showMessageBox(a.hwnd, "로그 파일 오류", "자동 CSV 로그 파일을 생성할 수 없습니다:\n"+err.Error(), mbOK|mbIconWarning)
		} else {
			a.autoCSV = l
		}
	}
	_ = a.engine.Start()
	a.engineStatus = a.engine.StatusText()
	a.syncButtons()
	a.updateStatusBar()
}

func (a *appState) stopMonitoring() {
	a.engine.Stop()
	if a.autoCSV != nil {
		_ = a.autoCSV.Close()
		a.autoCSV = nil
	}
	a.engineStatus = a.engine.StatusText()
	if a.hwnd != 0 {
		a.syncButtons()
		a.updateStatusBar()
	}
}

func (a *appState) syncButtons() {
	running := a.engine.IsRunning()
	if a.btnStart != 0 {
		if running {
			_, _, _ = procEnableWindow.Call(a.btnStart, 0)
		} else {
			_, _, _ = procEnableWindow.Call(a.btnStart, 1)
		}
	}
	if a.btnStop != 0 {
		if running {
			_, _, _ = procEnableWindow.Call(a.btnStop, 1)
		} else {
			_, _, _ = procEnableWindow.Call(a.btnStop, 0)
		}
	}
	if a.mode == viewLive {
		setWindowText(a.btnViewLive, "[●] 실시간 로그")
		setWindowText(a.btnViewSummary, "방화벽 신청용 요약")
	} else {
		setWindowText(a.btnViewLive, "실시간 로그")
		setWindowText(a.btnViewSummary, "[●] 방화벽 신청용 요약")
	}
}

type colDef struct {
	title string
	width int32
}

func (a *appState) setupColumns() {
	_, _, _ = procSendMessageW.Call(a.listView, lvmDeleteAllItems, 0, 0)
	for i := a.colCount - 1; i >= 0; i-- {
		_, _, _ = procSendMessageW.Call(a.listView, lvmDeleteColumn, uintptr(i), 0)
	}

	var cols []colDef
	if a.mode == viewLive {
		cols = []colDef{
			{"시각", 105},
			{"차단 유형", 110},
			{"대상 IP", 135},
			{"포트", 65},
			{"프로토콜", 70},
			{"도메인 / SNI", 210},
			{"프로세스", 150},
			{"PID", 65},
			{"상세", 250},
		}
	} else {
		cols = []colDef{
			{"대상 IP", 135},
			{"포트", 65},
			{"프로토콜", 70},
			{"도메인 / SNI", 210},
			{"차단 유형", 110},
			{"횟수", 60},
			{"관련 프로세스", 180},
			{"최초 시각", 145},
			{"최근 시각", 145},
		}
	}

	for i, c := range cols {
		col := lvColumnW{
			Mask:     lvcfFmt | lvcfWidth | lvcfText | lvcfSub,
			Fmt:      lvcfmtL,
			Cx:       c.width,
			PszText:  utf16Ptr(c.title),
			ISubItem: int32(i),
		}
		_, _, _ = procSendMessageW.Call(a.listView, lvmInsertColumnW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
	a.colCount = len(cols)
}

func (a *appState) drainPendingEvents() {
	a.pendingMu.Lock()
	batch := a.pendingEvents
	a.pendingEvents = nil
	a.pendingMu.Unlock()

	if len(batch) == 0 {
		return
	}

	for _, ev := range batch {
		if a.autoCSV != nil {
			_ = a.autoCSV.Write(ev)
		}
		a.events = append(a.events, ev)
		if len(a.events) > 20000 {
			a.events = a.events[len(a.events)-20000:]
		}
		a.recordSummary(ev)

		if a.mode == viewLive && a.matchesLiveFilter(ev) {
			a.insertLiveRow(ev)
		}
	}

	if a.mode == viewSummary {
		a.rebuildList()
	} else if a.autoScroll && len(a.visibleLive) > 0 {
		_, _, _ = procSendMessageW.Call(a.listView, lvmEnsureVisible, uintptr(len(a.visibleLive)-1), 0)
	}
	a.updateStatusBar()
}

func shouldUpgradeDomain(cur, next string) bool {
	if next == "" || cur == next {
		return false
	}
	if cur == "" {
		return true
	}
	return strings.HasPrefix(cur, "PTR: ") && !strings.HasPrefix(next, "PTR: ")
}

func (a *appState) drainPendingDomains() {
	a.pendingMu.Lock()
	updates := a.pendingDomains
	a.pendingDomains = nil
	a.pendingMu.Unlock()

	if len(updates) == 0 {
		return
	}

	latest := make(map[string]string, len(updates))
	for _, u := range updates {
		if prev, ok := latest[u.ip]; !ok || shouldUpgradeDomain(prev, u.domain) {
			latest[u.ip] = u.domain
		}
	}

	for i := range a.events {
		if next, ok := latest[a.events[i].DstIP]; ok && shouldUpgradeDomain(a.events[i].Domain, next) {
			a.events[i].Domain = next
		}
	}
	for k, s := range a.summaryMap {
		if next, ok := latest[k.DstIP]; ok && shouldUpgradeDomain(s.Domain, next) {
			s.Domain = next
		}
	}

	if a.mode == viewLive {
		for i := range a.visibleLive {
			if next, ok := latest[a.visibleLive[i].DstIP]; ok && shouldUpgradeDomain(a.visibleLive[i].Domain, next) {
				a.visibleLive[i].Domain = next
				a.updateRowDomainCell(int32(i), 5, next)
			}
		}
	} else {
		for i := range a.visibleSummary {
			if next, ok := latest[a.visibleSummary[i].DstIP]; ok && shouldUpgradeDomain(a.visibleSummary[i].Domain, next) {
				a.visibleSummary[i].Domain = next
				a.updateRowDomainCell(int32(i), 3, next)
			}
		}
	}
	a.updateStatusBar()
}

func (a *appState) updateRowDomainCell(rowIdx int32, colIdx int32, domain string) {
	if a.listView == 0 {
		return
	}
	subItem := lvItemW{
		Mask:     lvifText,
		IItem:    rowIdx,
		ISubItem: colIdx,
		PszText:  utf16Ptr(domain),
	}
	_, _, _ = procSendMessageW.Call(a.listView, lvmSetItemTextW, uintptr(rowIdx), uintptr(unsafe.Pointer(&subItem)))
}

func (a *appState) recordSummary(ev model.BlockEvent) {
	k := model.SummaryKey{
		DstIP:    ev.DstIP,
		DstPort:  ev.DstPort,
		Protocol: ev.Protocol,
		Reason:   ev.Reason,
	}
	s, exists := a.summaryMap[k]
	if !exists {
		s = &model.SummaryEntry{
			DstIP:     ev.DstIP,
			DstPort:   ev.DstPort,
			Protocol:  ev.Protocol,
			Domain:    ev.Domain,
			Reason:    ev.Reason,
			Processes: make(map[string]struct{}),
			FirstSeen: ev.Timestamp,
			LastSeen:  ev.Timestamp,
		}
		a.summaryMap[k] = s
	}
	s.Count++
	if shouldUpgradeDomain(s.Domain, ev.Domain) {
		s.Domain = ev.Domain
	}
	if ev.ProcessName != "" {
		s.Processes[ev.ProcessName] = struct{}{}
	}
	if ev.Timestamp.Before(s.FirstSeen) {
		s.FirstSeen = ev.Timestamp
	}
	if ev.Timestamp.After(s.LastSeen) {
		s.LastSeen = ev.Timestamp
	}
	s.LastDetail = ev.Detail
}

func (a *appState) rebuildList() {
	_, _, _ = procSendMessageW.Call(a.listView, wmSetRedraw, 0, 0)
	_, _, _ = procSendMessageW.Call(a.listView, lvmDeleteAllItems, 0, 0)

	if a.mode == viewLive {
		a.visibleLive = a.visibleLive[:0]
		for _, ev := range a.events {
			if a.matchesLiveFilter(ev) {
				a.insertLiveRow(ev)
			}
		}
		if a.autoScroll && len(a.visibleLive) > 0 {
			_, _, _ = procSendMessageW.Call(a.listView, lvmEnsureVisible, uintptr(len(a.visibleLive)-1), 0)
		}
	} else {
		all := a.sortedSummaries()
		a.visibleSummary = a.visibleSummary[:0]
		for _, s := range all {
			if a.matchesSummaryFilter(s) {
				a.insertSummaryRow(s)
			}
		}
	}

	_, _, _ = procSendMessageW.Call(a.listView, wmSetRedraw, 1, 0)
}

func (a *appState) sortedSummaries() []model.SummaryEntry {
	out := make([]model.SummaryEntry, 0, len(a.summaryMap))
	for _, s := range a.summaryMap {
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].LastSeen.After(out[j].LastSeen)
	})
	return out
}

func (a *appState) matchesLiveFilter(ev model.BlockEvent) bool {
	if a.filterText == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{
		string(ev.Reason),
		ev.DstIP,
		strconv.Itoa(int(ev.DstPort)),
		ev.Protocol,
		ev.Domain,
		ev.ProcessName,
		ev.Detail,
	}, " "))
	return strings.Contains(hay, a.filterText)
}

func (a *appState) matchesSummaryFilter(s model.SummaryEntry) bool {
	if a.filterText == "" {
		return true
	}
	hay := strings.ToLower(strings.Join([]string{
		string(s.Reason),
		s.DstIP,
		strconv.Itoa(int(s.DstPort)),
		s.Protocol,
		s.Domain,
		s.ProcessesString(),
		s.LastDetail,
	}, " "))
	return strings.Contains(hay, a.filterText)
}

func (a *appState) insertLiveRow(ev model.BlockEvent) {
	idx := int32(len(a.visibleLive))
	a.visibleLive = append(a.visibleLive, ev)

	pidStr := ""
	if ev.PID != 0 {
		pidStr = strconv.FormatUint(uint64(ev.PID), 10)
	}
	cells := []string{
		ev.Timestamp.Format("15:04:05.000"),
		string(ev.Reason),
		ev.DstIP,
		strconv.FormatUint(uint64(ev.DstPort), 10),
		ev.Protocol,
		ev.Domain,
		ev.ProcessName,
		pidStr,
		ev.Detail,
	}
	a.insertRowCells(idx, cells)
}

func (a *appState) insertSummaryRow(s model.SummaryEntry) {
	idx := int32(len(a.visibleSummary))
	a.visibleSummary = append(a.visibleSummary, s)

	cells := []string{
		s.DstIP,
		strconv.FormatUint(uint64(s.DstPort), 10),
		s.Protocol,
		s.Domain,
		string(s.Reason),
		strconv.Itoa(s.Count),
		s.ProcessesString(),
		s.FirstSeen.Format("2006-01-02 15:04:05"),
		s.LastSeen.Format("2006-01-02 15:04:05"),
	}
	a.insertRowCells(idx, cells)
}

func (a *appState) insertRowCells(idx int32, cells []string) {
	if len(cells) == 0 {
		return
	}
	item := lvItemW{
		Mask:    lvifText,
		IItem:   idx,
		PszText: utf16Ptr(cells[0]),
	}
	inserted, _, _ := procSendMessageW.Call(a.listView, lvmInsertItemW, 0, uintptr(unsafe.Pointer(&item)))
	rowIdx := int32(inserted)
	if rowIdx < 0 {
		return
	}
	for sub := 1; sub < len(cells); sub++ {
		subItem := lvItemW{
			Mask:     lvifText,
			IItem:    rowIdx,
			ISubItem: int32(sub),
			PszText:  utf16Ptr(cells[sub]),
		}
		_, _, _ = procSendMessageW.Call(a.listView, lvmSetItemTextW, uintptr(rowIdx), uintptr(unsafe.Pointer(&subItem)))
	}
}

func (a *appState) exportCurrentViewCSV() {
	prefix := "fw_blocked_log"
	if a.mode == viewSummary {
		prefix = "fw_blocked_summary"
	}
	defaultName := fmt.Sprintf("%s_%s.csv", prefix, time.Now().Format("20060102_150405"))
	path, ok := saveCSVDialog(a.hwnd, defaultName)
	if !ok {
		return
	}

	var err error
	if a.mode == viewLive {
		err = logger.ExportEventsCSV(path, a.visibleLive)
	} else {
		err = logger.ExportSummaryCSV(path, a.visibleSummary)
	}
	if err != nil {
		showMessageBox(a.hwnd, "내보내기 실패", "CSV 저장 중 오류가 발생했습니다:\n"+err.Error(), mbOK|mbIconError)
		return
	}
	showMessageBox(a.hwnd, "내보내기 완료", "CSV 파일을 저장했습니다:\n"+path, mbOK|mbIconInfo)
}

func (a *appState) installBrowserExtension() {
	extDir := filepath.Join(a.baseDir, "browser-ext")
	if err := browserext.ExtractTo(extDir); err != nil {
		showMessageBox(a.hwnd, "확장 파일 추출 실패", "브라우저 확장 파일을 생성하지 못했습니다:\n"+err.Error(), mbOK|mbIconError)
		return
	}
	openFolder(extDir)
	msg := fmt.Sprintf(
		"브라우저 동반 확장 파일이 아래 폴더에 준비되었습니다.\n%s\n\n"+
			"[Edge / Chrome 1회 등록 방법]\n"+
			"1. 주소창에 edge://extensions (또는 chrome://extensions) 입력\n"+
			"2. '개발자 모드' 스위치 켜기\n"+
			"3. '압축 풀린 확장 로드(압축 해제된 확장 프로그램 로드)' 클릭 후 위 폴더 선택\n\n"+
			"등록 후에는 Edge/Chrome에서 막히는 요청의 전체 URL, 도메인, IP가\n"+
			"FW-Monitor 목록에 자동으로 표시되며 기존 SYN_DROP 행의 도메인도 보강됩니다.",
		extDir,
	)
	showMessageBox(a.hwnd, "브라우저 확장 설치 안내", msg, mbOK|mbIconInfo)
}

func (a *appState) showDiagnostics() {
	st := a.engine.Stats()
	adminStr := "일반(제한 모드)"
	if st.IsAdmin {
		adminStr = "관리자"
	}
	ifList := "없음"
	if len(st.ActiveInterfaces) > 0 {
		ifList = strings.Join(st.ActiveInterfaces, ", ")
	}
	etwStr := "비활성"
	if st.ETWActive {
		etwStr = fmt.Sprintf("활성 (수신 이벤트 %d건, 매핑 %d건)", st.ETWEvents, st.ETWMappings)
	} else if st.ETWError != "" {
		etwStr = "실패 (" + st.ETWError + ")"
	}
	bridgeStr := "비활성"
	if st.BridgeActive {
		bridgeStr = fmt.Sprintf("활성 (%s — 차단 %d건, DNS %d건)", st.BridgeAddr, st.BrowserEvents, st.BrowserDNSMappings)
	} else if st.BridgeError != "" {
		bridgeStr = "실패 (" + st.BridgeError + ")"
	}
	pktNote := ""
	if st.OutboundPkts > 0 && st.InboundPkts == 0 {
		pktNote = "\n  ※ 인바운드 패킷이 0건입니다(Windows 방화벽에서 Raw Socket 수신 차단 가능성)."
	}
	msg := fmt.Sprintf(
		"실행 권한: %s\n"+
			"Raw Socket 인터페이스(%d개): %s\n"+
			"패킷 캡처: 송신 %d건 / 수신 %d건%s\n"+
			"DNS-Client ETW: %s\n"+
			"브라우저 확장 브리지: %s\n\n"+
			"도메인 학습 현황 (총 캐시 %d건):\n"+
			"  - OS DNS 캐시 / hosts: %d건\n"+
			"  - 브라우저 확장 DNS: %d건\n"+
			"  - TLS SNI / HTTP: %d건\n"+
			"  - QUIC (HTTP/3) SNI: %d건\n"+
			"  - UDP 53 어시스트: %d건\n"+
			"  - 역조회(PTR): %d건\n\n"+
			"[Edge/Chrome 전체 URL까지 보려면]\n"+
			"상단 '브라우저 확장' 버튼을 눌러 Edge/Chrome에 동반 확장을 1회 등록하면\n"+
			"보안 DNS(DoH)가 켜져 있어도 차단 URL과 도메인이 즉시 표시됩니다.",
		adminStr,
		len(st.ActiveInterfaces), ifList,
		st.OutboundPkts, st.InboundPkts, pktNote,
		etwStr,
		bridgeStr,
		st.DomainCacheCount,
		st.OSCacheMappings,
		st.BrowserDNSMappings,
		st.SNIMappings,
		st.QUICMappings,
		st.DNSAssistMappings,
		st.PTRMappings,
	)
	showMessageBox(a.hwnd, "FW-Monitor 진단 정보", msg, mbOK|mbIconInfo)
}

func (a *appState) updateStatusBar() {
	if a.lblStatus == 0 {
		return
	}
	adminLabel := "권한: 제한(일반)"
	if a.isAdmin {
		adminLabel = "권한: 관리자"
	}
	csvInfo := "자동 저장: 대기"
	if a.autoCSV != nil {
		csvInfo = "자동 저장: " + filepath.Base(a.autoCSV.Path())
	}
	st := a.engine.Stats()
	text := fmt.Sprintf("%s | %s | 캐시 %d건 (ETW:%d 확장:%d SNI:%d QUIC:%d PTR:%d) | 차단 %d건 (고유 %d건) | %s",
		adminLabel,
		a.engineStatus,
		st.DomainCacheCount,
		st.ETWMappings,
		st.BrowserDNSMappings,
		st.SNIMappings,
		st.QUICMappings,
		st.PTRMappings,
		len(a.events),
		len(a.summaryMap),
		csvInfo,
	)
	if a.clipNotice != "" {
		text += " | " + a.clipNotice
	} else {
		text += " | 더블클릭: IP:포트 복사"
	}
	setWindowText(a.lblStatus, text)
}
