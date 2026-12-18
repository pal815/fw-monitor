package winnet

import (
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"fw-monitor/internal/model"
)

const (
	etwSessionName = "FWMonitorDnsSession"

	eventTraceControlStop      uint32 = 1
	eventTraceRealTimeMode     uint32 = 0x00000100
	wnodeFlagTracedGUID        uint32 = 0x00020000
	eventControlCodeEnable     uint32 = 1
	traceLevelVerbose          uint8  = 5
	processTraceModeRealTime   uint32 = 0x00000100
	processTraceModeEventRec   uint32 = 0x10000000
	invalidProcessTraceHandle         = ^uintptr(0)
	dnsClientKeywordAll        uint64 = ^uint64(0)

	dnsEventQueryCompleted uint16 = 3008
	dnsEventCacheLookup    uint16 = 3018
	dnsEventQueryResponse  uint16 = 3020
)

var (
	// {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} Microsoft-Windows-DNS-Client
	dnsClientProviderGUID = etwGuid{
		Data1: 0x1C95126E,
		Data2: 0x7EEA,
		Data3: 0x49A9,
		Data4: [8]byte{0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D},
	}

	procStartTraceW   = advapi32DLL.NewProc("StartTraceW")
	procControlTraceW = advapi32DLL.NewProc("ControlTraceW")
	procEnableTraceEx = advapi32DLL.NewProc("EnableTraceEx2")
	procOpenTraceW    = advapi32DLL.NewProc("OpenTraceW")
	procProcessTrace  = advapi32DLL.NewProc("ProcessTrace")
	procCloseTrace    = advapi32DLL.NewProc("CloseTrace")

	tdhDLL               = syscall.NewLazyDLL("tdh.dll")
	procTdhGetPropSize   = tdhDLL.NewProc("TdhGetPropertySize")
	procTdhGetProperty   = tdhDLL.NewProc("TdhGetProperty")
)

type etwGuid struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type wnodeHeader struct {
	BufferSize        uint32
	ProviderId        uint32
	HistoricalContext uint64
	TimeStamp         int64
	Guid              etwGuid
	ClientContext     uint32
	Flags             uint32
}

type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadId      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

type eventTraceHeader struct {
	Size           uint16
	FieldTypeFlags uint16
	Type           uint8
	Level          uint8
	Version        uint16
	ThreadId       uint32
	ProcessId      uint32
	TimeStamp      int64
	Guid           etwGuid
	ProcessorTime  uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceId       uint32
	ParentInstanceId uint32
	ParentGuid       etwGuid
	MofData          uintptr
	MofLength        uint32
	ClientContext    uint32
}

type systemTime struct {
	Year         uint16
	Month        uint16
	DayOfWeek    uint16
	Day          uint16
	Hour         uint16
	Minute       uint16
	Second       uint16
	Milliseconds uint16
}

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate systemTime
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate systemTime
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGuid    etwGuid
	LoggerName         uintptr
	LogFileName        uintptr
	TimeZone           timeZoneInformation
	_                  uint32
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

type eventTraceLogfileW struct {
	LogFileName      *uint16
	LoggerName       *uint16
	CurrentTime      int64
	BuffersRead      uint32
	ProcessTraceMode uint32
	CurrentEvent     eventTrace
	LogfileHeader    traceLogfileHeader
	BufferCallback   uintptr
	BufferSize       uint32
	Filled           uint32
	EventsLost       uint32
	_                uint32
	EventCallback    uintptr
	IsKernelTrace    uint32
	_                uint32
	Context          uintptr
}

type eventDescriptor struct {
	Id      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadId        uint32
	ProcessId       uint32
	TimeStamp       int64
	ProviderId      etwGuid
	EventDescriptor eventDescriptor
	KernelTime      uint32
	UserTime        uint32
	ActivityId      etwGuid
}

type etwBufferContext struct {
	ProcessorNumber uint8
	Alignment       uint8
	LoggerId        uint16
}

type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     etwBufferContext
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      uintptr
	UserData          uintptr
	UserContext       uintptr
}

type propertyDataDescriptor struct {
	PropertyName uintptr
	ArrayIndex   uint32
	Reserved     uint32
}

// ETWDNSSubscriber subscribes to real-time Microsoft-Windows-DNS-Client ETW events.
type ETWDNSSubscriber struct {
	sessionName string
	sessionPtr  *uint16
	sessionHnd  uint64
	traceHnd    uintptr
	logfile     eventTraceLogfileW
	onMapping   func(ip string, domain string)

	eventsTotal   atomic.Uint64
	dnsEvents     atomic.Uint64
	mappingsFound atomic.Uint64

	mu      sync.Mutex
	stopped bool
	wg      sync.WaitGroup
}

// EventsTotal returns the total count of ETW records received by the callback.
func (s *ETWDNSSubscriber) EventsTotal() uint64 { return s.eventsTotal.Load() }

// DNSEvents returns the count of DNS completion/cache-lookup/response events (3008/3018/3020).
func (s *ETWDNSSubscriber) DNSEvents() uint64 { return s.dnsEvents.Load() }

// MappingsFound returns the count of IP-to-domain mappings extracted from ETW events.
func (s *ETWDNSSubscriber) MappingsFound() uint64 { return s.mappingsFound.Load() }

// StartETWDNS starts a real-time ETW trace session for Microsoft-Windows-DNS-Client.
func StartETWDNS(onMapping func(ip string, domain string)) (*ETWDNSSubscriber, error) {
	sessionPtr, err := syscall.UTF16PtrFromString(etwSessionName)
	if err != nil {
		return nil, err
	}

	// Clean up any stale session with the same name from a previous crash.
	stopProps := makeSessionPropertiesBuf(etwSessionName)
	_, _, _ = procControlTraceW.Call(
		0,
		uintptr(unsafe.Pointer(sessionPtr)),
		uintptr(unsafe.Pointer(&stopProps[0])),
		uintptr(eventTraceControlStop),
	)

	propsBuf := makeSessionPropertiesBuf(etwSessionName)
	var sessionHandle uint64
	r1, _, _ := procStartTraceW.Call(
		uintptr(unsafe.Pointer(&sessionHandle)),
		uintptr(unsafe.Pointer(sessionPtr)),
		uintptr(unsafe.Pointer(&propsBuf[0])),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("StartTraceW failed: error %d", r1)
	}

	r1, _, _ = procEnableTraceEx.Call(
		uintptr(sessionHandle),
		uintptr(unsafe.Pointer(&dnsClientProviderGUID)),
		uintptr(eventControlCodeEnable),
		uintptr(traceLevelVerbose),
		uintptr(dnsClientKeywordAll),
		0,
		0,
		0,
	)
	if r1 != 0 {
		_, _, _ = procControlTraceW.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(sessionPtr)),
			uintptr(unsafe.Pointer(&stopProps[0])),
			uintptr(eventTraceControlStop),
		)
		return nil, fmt.Errorf("EnableTraceEx2 failed: error %d", r1)
	}

	sub := &ETWDNSSubscriber{
		sessionName: etwSessionName,
		sessionPtr:  sessionPtr,
		sessionHnd:  sessionHandle,
		traceHnd:    invalidProcessTraceHandle,
		onMapping:   onMapping,
	}

	cb := syscall.NewCallback(sub.handleEventRecord)
	sub.logfile = eventTraceLogfileW{
		LoggerName:       sessionPtr,
		ProcessTraceMode: processTraceModeRealTime | processTraceModeEventRec,
		EventCallback:    cb,
	}
	traceHandle, _, _ := procOpenTraceW.Call(uintptr(unsafe.Pointer(&sub.logfile)))
	if traceHandle == invalidProcessTraceHandle || traceHandle == 0 {
		_, _, _ = procControlTraceW.Call(
			uintptr(sessionHandle),
			uintptr(unsafe.Pointer(sessionPtr)),
			uintptr(unsafe.Pointer(&stopProps[0])),
			uintptr(eventTraceControlStop),
		)
		return nil, fmt.Errorf("OpenTraceW failed")
	}
	sub.traceHnd = traceHandle

	sub.wg.Add(1)
	go sub.processLoop()
	return sub, nil
}

func makeSessionPropertiesBuf(sessionName string) []byte {
	hdrSize := int(unsafe.Sizeof(eventTraceProperties{}))
	nameU16, _ := syscall.UTF16FromString(sessionName)
	buf := make([]byte, hdrSize+len(nameU16)*2+1024)
	props := (*eventTraceProperties)(unsafe.Pointer(&buf[0]))
	props.Wnode.BufferSize = uint32(len(buf))
	props.Wnode.ClientContext = 1 // QPC
	props.Wnode.Flags = wnodeFlagTracedGUID
	props.BufferSize = 16
	props.MinimumBuffers = 2
	props.MaximumBuffers = 16
	props.LogFileMode = eventTraceRealTimeMode
	props.FlushTimer = 1
	props.LoggerNameOffset = uint32(hdrSize)

	dst := unsafe.Slice((*uint16)(unsafe.Pointer(&buf[hdrSize])), len(nameU16))
	copy(dst, nameU16)
	return buf
}

func (s *ETWDNSSubscriber) processLoop() {
	defer s.wg.Done()
	h := s.traceHnd
	_, _, _ = procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
}

// Stop terminates the ETW trace session and waits for ProcessTrace to exit.
func (s *ETWDNSSubscriber) Stop() {
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	s.mu.Unlock()

	stopProps := makeSessionPropertiesBuf(s.sessionName)
	_, _, _ = procControlTraceW.Call(
		uintptr(s.sessionHnd),
		uintptr(unsafe.Pointer(s.sessionPtr)),
		uintptr(unsafe.Pointer(&stopProps[0])),
		uintptr(eventTraceControlStop),
	)
	if s.traceHnd != invalidProcessTraceHandle && s.traceHnd != 0 {
		_, _, _ = procCloseTrace.Call(s.traceHnd)
	}
	s.wg.Wait()
}

func (s *ETWDNSSubscriber) handleEventRecord(recPtr uintptr) uintptr {
	if recPtr == 0 {
		return 0
	}
	s.eventsTotal.Add(1)
	rec := (*eventRecord)(nativePtr(recPtr))
	eventID := rec.EventHeader.EventDescriptor.Id
	if eventID != dnsEventQueryCompleted && eventID != dnsEventCacheLookup && eventID != dnsEventQueryResponse {
		return 0
	}
	s.dnsEvents.Add(1)

	qname, ok1 := tdhReadUTF16Prop(recPtr, "QueryName")
	qresults, ok2 := tdhReadUTF16Prop(recPtr, "QueryResults")
	if (!ok1 || !ok2) && rec.UserData != 0 && rec.UserDataLength > 0 {
		raw := unsafe.Slice((*byte)(nativePtr(rec.UserData)), rec.UserDataLength)
		fqn, fres, fok := ParseDNSClientUserData(raw)
		if fok {
			if !ok1 {
				qname = fqn
			}
			if !ok2 {
				qresults = fres
			}
		}
	}

	qname = strings.TrimSuffix(strings.TrimSpace(qname), ".")
	if qname == "" || qresults == "" || s.onMapping == nil {
		return 0
	}

	for _, ip := range ParseDNSQueryResults(qresults) {
		s.mappingsFound.Add(1)
		s.onMapping(ip, qname)
	}
	return 0
}

func tdhReadUTF16Prop(recPtr uintptr, propName string) (string, bool) {
	if err := procTdhGetPropSize.Find(); err != nil {
		return "", false
	}
	nameU16, err := syscall.UTF16PtrFromString(propName)
	if err != nil {
		return "", false
	}
	desc := propertyDataDescriptor{
		PropertyName: uintptr(unsafe.Pointer(nameU16)),
		ArrayIndex:   0xFFFFFFFF,
	}
	var propSize uint32
	r1, _, _ := procTdhGetPropSize.Call(
		recPtr,
		0,
		0,
		1,
		uintptr(unsafe.Pointer(&desc)),
		uintptr(unsafe.Pointer(&propSize)),
	)
	if r1 != 0 || propSize == 0 || propSize > 32768 {
		return "", false
	}
	buf := make([]byte, propSize)
	r1, _, _ = procTdhGetProperty.Call(
		recPtr,
		0,
		0,
		1,
		uintptr(unsafe.Pointer(&desc)),
		uintptr(propSize),
		uintptr(unsafe.Pointer(&buf[0])),
	)
	if r1 != 0 {
		return "", false
	}
	return decodeUTF16LESlice(buf), true
}

// ParseDNSClientUserData decodes QueryName and QueryResults from raw UserData bytes
// for DNS-Client events 3008, 3018, and 3020 as a fallback when TDH is unavailable.
func ParseDNSClientUserData(raw []byte) (queryName string, queryResults string, ok bool) {
	nameEnd := findUTF16Nul(raw, 0)
	if nameEnd < 0 {
		return "", "", false
	}
	queryName = decodeUTF16LESlice(raw[:nameEnd])
	// Between QueryName (NUL-terminated UTF-16) and QueryResults sit 16 fixed bytes
	// across events 3008 (4+8+4), 3018 (4+8+4), and 3020 (4+4+4+4).
	resStart := nameEnd + 2 + 16
	if resStart >= len(raw) {
		return queryName, "", false
	}
	resEnd := findUTF16Nul(raw, resStart)
	if resEnd < 0 {
		resEnd = len(raw)
	}
	queryResults = decodeUTF16LESlice(raw[resStart:resEnd])
	return queryName, queryResults, queryName != ""
}

func findUTF16Nul(b []byte, start int) int {
	for i := start; i+1 < len(b); i += 2 {
		if b[i] == 0 && b[i+1] == 0 {
			return i
		}
	}
	return -1
}

func decodeUTF16LESlice(b []byte) string {
	n := len(b) / 2
	if n == 0 {
		return ""
	}
	u16 := make([]uint16, 0, n)
	for i := 0; i+1 < len(b); i += 2 {
		v := uint16(b[i]) | uint16(b[i+1])<<8
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return string(utf16.Decode(u16))
}

// ParseDNSQueryResults extracts normalized IPv4/IPv6 strings from Windows DNS-Client
// QueryResults strings such as "type: 1 93.184.216.34;type: 5 alias.com;".
func ParseDNSQueryResults(results string) []string {
	if results == "" {
		return nil
	}
	parts := strings.Split(results, ";")
	out := make([]string, 0, len(parts))
	seen := make(map[string]struct{})
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.HasPrefix(part, "type:") {
			fields := strings.Fields(part)
			if len(fields) >= 3 {
				part = fields[len(fields)-1]
			} else {
				continue
			}
		}
		ip := net.ParseIP(part)
		if ip == nil {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if model.IsAlwaysIgnoredIP(ip) {
			continue
		}
		s := ip.String()
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}
