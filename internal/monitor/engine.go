package monitor

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"fw-monitor/internal/bridge"
	"fw-monitor/internal/model"
	"fw-monitor/internal/packet"
	"fw-monitor/internal/winnet"
)

const (
	sioRcvAll        uint32 = 0x98000001
	soRcvBuf                = 0x1002
	defaultRcvBuf           = 4 * 1024 * 1024
	defaultSynTimeout       = 4 * time.Second
	defaultDpiWindow        = 5 * time.Second
	defaultDnsTimeout       = 3500 * time.Millisecond
	defaultDedupWindow      = 5 * time.Second
	flowStaleTTL            = 15 * time.Second
	tlsReassemblyBufCap     = 8192
	quicFlowTTL             = 5 * time.Second
	ptrCooldown             = 30 * time.Minute
	ptrLookupTimeout        = 1500 * time.Millisecond
	ptrWorkers              = 4
	dnsAssistDelay          = 200 * time.Millisecond
	dnsAssistCooldown       = 5 * time.Minute
	dnsAssistTimeout        = 1500 * time.Millisecond
	dnsAssistWorkers        = 2
)

type flowState uint8

const (
	stateSynSent flowState = iota
	stateEstablished
)

type flowKey struct {
	localIP    string
	localPort  uint16
	remoteIP   string
	remotePort uint16
}

type tcpFlow struct {
	state          flowState
	firstSynAt     time.Time
	lastActiveAt   time.Time
	establishedAt  time.Time
	synCount       int
	clientDataSent bool
	serverDataRecv bool
	reported       bool
	domain         string
	pid            uint32
	procName       string
	procPath       string
	tlsBaseSeq     uint32
	tlsHasBase     bool
	tlsBuf         []byte
	tlsMaxEnd      int
	sniExtracted   bool
}

type quicCryptoAsm struct {
	buf      []byte
	maxEnd   int
	lastSeen time.Time
	done     bool
}

type dnsKey struct {
	serverIP string
	srcPort  uint16
	txID     uint16
}

type dnsQuery struct {
	domain   string
	serverIP string
	srcPort  uint16
	sentAt   time.Time
	assisted bool
}

type tcpSynWatch struct {
	firstSeen time.Time
	reported  bool
	pid       uint32
}

type dedupKey struct {
	reason   model.BlockReason
	dstIP    string
	dstPort  uint16
	procName string
	domain   string
}

// Config configures the monitoring engine.
type Config struct {
	SynTimeout       time.Duration
	ExcludePrivate   bool
	IncludeDNS       bool
	EnablePTR        bool
	OnEvent          func(model.BlockEvent)
	OnStatus         func(string)
	OnDomainResolved func(ip string, domain string)
}

// EngineStats reports live runtime diagnostics for packet capture and domain sources.
type EngineStats struct {
	IsAdmin           bool
	Running           bool
	ActiveInterfaces  []string
	OutboundPkts      uint64
	InboundPkts       uint64
	ETWActive         bool
	ETWError          string
	ETWEvents         uint64
	ETWMappings       uint64
	OSCacheMappings   uint64
	SNIMappings       uint64
	QUICMappings      uint64
	DNSAssistMappings  uint64
	PTRMappings        uint64
	BridgeActive       bool
	BridgeAddr         string
	BridgeError        string
	BrowserEvents      uint64
	BrowserDNSMappings uint64
	DomainCacheCount   int
}

// Engine monitors network traffic via Windows raw sockets and TCP table snapshots
// in a 100% passive, read-only manner.
type Engine struct {
	synTimeout         atomic.Int64 // nanoseconds
	exclPriv           atomic.Bool
	inclDNS            atomic.Bool
	enablePTR          atomic.Bool
	running            atomic.Bool
	activeIfs          atomic.Int32
	etwActive          atomic.Bool
	bridgeActive       atomic.Bool
	outboundPkts       atomic.Uint64
	inboundPkts        atomic.Uint64
	osCacheMappings    atomic.Uint64
	sniMappings        atomic.Uint64
	quicMappings       atomic.Uint64
	dnsAssistMappings  atomic.Uint64
	ptrMappings        atomic.Uint64
	browserEvents      atomic.Uint64
	browserDNSMappings atomic.Uint64
	isAdmin            bool
	etwErr             string
	bridgeErr          string

	onEvent  func(model.BlockEvent)
	onStatus func(string)
	onDomain func(ip string, domain string)

	dnsCache  *DNSCache
	resolver  *winnet.ProcessResolver
	etwDNS    *winnet.ETWDNSSubscriber
	bridgeSrv *bridge.Server

	tcpLookup   func(localIP string, localPort uint16, remoteIP string, remotePort uint16) (uint32, bool)
	tcpSnapshot func() ([]winnet.TCPEntry, error)
	ptrLookup   func(ctx context.Context, ip string) ([]string, error)
	hostLookup  func(ctx context.Context, host string) ([]net.IPAddr, error)

	mu             sync.Mutex
	flows          map[flowKey]*tcpFlow
	quicFlows      map[string]*quicCryptoAsm
	dnsPending     map[dnsKey]*dnsQuery
	tcpSynMap      map[flowKey]*tcpSynWatch
	dedupMap       map[dedupKey]time.Time
	ptrTried       map[string]time.Time
	ptrCh          chan string
	dnsAssistTried map[string]time.Time
	dnsAssistCh    chan string

	sockMu   sync.Mutex
	sockets  map[string]syscall.Handle
	localIPs map[string]struct{}

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewEngine creates a new monitoring Engine with the provided configuration.
func NewEngine(cfg Config) *Engine {
	if cfg.SynTimeout <= 0 {
		cfg.SynTimeout = defaultSynTimeout
	}
	e := &Engine{
		onEvent:     cfg.OnEvent,
		onStatus:    cfg.OnStatus,
		onDomain:    cfg.OnDomainResolved,
		isAdmin:     winnet.IsAdmin(),
		dnsCache:    NewDNSCache(),
		resolver:    winnet.NewProcessResolver(),
		tcpLookup:      winnet.LookupOwner,
		tcpSnapshot:    winnet.SnapshotTCP,
		ptrLookup:      net.DefaultResolver.LookupAddr,
		hostLookup:     net.DefaultResolver.LookupIPAddr,
		flows:          make(map[flowKey]*tcpFlow),
		quicFlows:      make(map[string]*quicCryptoAsm),
		dnsPending:     make(map[dnsKey]*dnsQuery),
		tcpSynMap:      make(map[flowKey]*tcpSynWatch),
		dedupMap:       make(map[dedupKey]time.Time),
		ptrTried:       make(map[string]time.Time),
		ptrCh:          make(chan string, 256),
		dnsAssistTried: make(map[string]time.Time),
		dnsAssistCh:    make(chan string, 128),
		sockets:     make(map[string]syscall.Handle),
		localIPs:    make(map[string]struct{}),
	}
	e.synTimeout.Store(int64(cfg.SynTimeout))
	e.exclPriv.Store(cfg.ExcludePrivate)
	e.inclDNS.Store(cfg.IncludeDNS)
	e.enablePTR.Store(cfg.EnablePTR)
	return e
}

// SetExcludePrivate updates whether private RFC1918/ULA destination IPs are suppressed.
func (e *Engine) SetExcludePrivate(v bool) {
	e.exclPriv.Store(v)
}

// ExcludePrivate reports whether private destination IPs are currently excluded.
func (e *Engine) ExcludePrivate() bool {
	return e.exclPriv.Load()
}

// SetIncludeDNS updates whether DNS block/timeout events are emitted.
func (e *Engine) SetIncludeDNS(v bool) {
	e.inclDNS.Store(v)
}

// IncludeDNS reports whether DNS block/timeout events are enabled.
func (e *Engine) IncludeDNS() bool {
	return e.inclDNS.Load()
}

// SetEnablePTR updates whether asynchronous reverse-DNS (PTR) fallback is enabled.
func (e *Engine) SetEnablePTR(v bool) {
	e.enablePTR.Store(v)
}

// EnablePTR reports whether reverse-DNS (PTR) fallback is enabled.
func (e *Engine) EnablePTR() bool {
	return e.enablePTR.Load()
}

// SynTimeout returns the configured SYN timeout duration.
func (e *Engine) SynTimeout() time.Duration {
	return time.Duration(e.synTimeout.Load())
}

// ActiveInterfaces returns the count of active raw-socket-bound IPv4 interfaces.
func (e *Engine) ActiveInterfaces() int {
	return int(e.activeIfs.Load())
}

// IsRunning reports whether the engine is actively monitoring.
func (e *Engine) IsRunning() bool {
	return e.running.Load()
}

// DomainCacheCount returns the number of IP-to-domain mappings currently cached.
func (e *Engine) DomainCacheCount() int {
	return e.dnsCache.Len()
}

// Stats returns a snapshot of live capture and domain-resolution diagnostics.
func (e *Engine) Stats() EngineStats {
	e.sockMu.Lock()
	ifs := make([]string, 0, len(e.sockets))
	for ip := range e.sockets {
		ifs = append(ifs, ip)
	}
	e.sockMu.Unlock()
	sort.Strings(ifs)

	e.mu.Lock()
	etwErr := e.etwErr
	sub := e.etwDNS
	bErr := e.bridgeErr
	bSrv := e.bridgeSrv
	e.mu.Unlock()

	var etwEvents, etwMappings uint64
	if sub != nil {
		etwEvents = sub.EventsTotal()
		etwMappings = sub.MappingsFound()
	}
	bAddr := bridge.DefaultAddr
	if bSrv != nil {
		bAddr = bSrv.Addr()
	}

	return EngineStats{
		IsAdmin:            e.isAdmin,
		Running:            e.running.Load(),
		ActiveInterfaces:   ifs,
		OutboundPkts:       e.outboundPkts.Load(),
		InboundPkts:        e.inboundPkts.Load(),
		ETWActive:          e.etwActive.Load(),
		ETWError:           etwErr,
		ETWEvents:          etwEvents,
		ETWMappings:        etwMappings,
		OSCacheMappings:    e.osCacheMappings.Load(),
		SNIMappings:        e.sniMappings.Load(),
		QUICMappings:       e.quicMappings.Load(),
		DNSAssistMappings:  e.dnsAssistMappings.Load(),
		PTRMappings:        e.ptrMappings.Load(),
		BridgeActive:       e.bridgeActive.Load(),
		BridgeAddr:         bAddr,
		BridgeError:        bErr,
		BrowserEvents:      e.browserEvents.Load(),
		BrowserDNSMappings: e.browserDNSMappings.Load(),
		DomainCacheCount:   e.dnsCache.Len(),
	}
}

// StatusText returns a human-readable Korean status string for the engine.
func (e *Engine) StatusText() string {
	if !e.running.Load() {
		return "중지됨"
	}
	n := e.ActiveInterfaces()
	etw := e.etwActive.Load()
	br := e.bridgeActive.Load()
	if n == 0 && !etw && !e.isAdmin {
		if br {
			return "감시 중 (제한 모드: TCP 테이블 + 브라우저 확장)"
		}
		return "감시 중 (제한 모드: 관리자 권한 필요 — TCP 테이블만 감시)"
	}
	var parts []string
	if n > 0 {
		parts = append(parts, fmt.Sprintf("Raw Socket %d개", n))
	}
	if etw {
		parts = append(parts, "DNS ETW")
	}
	if br {
		parts = append(parts, "브라우저 확장")
	}
	parts = append(parts, "TCP 테이블")
	return fmt.Sprintf("감시 중 (%s)", strings.Join(parts, " + "))
}

// Start begins passive monitoring on active interfaces, Windows DNS ETW/cache, and TCP table.
func (e *Engine) Start() error {
	if e.running.Swap(true) {
		return nil
	}
	e.isAdmin = winnet.IsAdmin()
	e.stopCh = make(chan struct{})
	e.stopOnce = sync.Once{}

	e.seedOSDNS(time.Now())

	if sub, err := winnet.StartETWDNS(func(ip, domain string) {
		now := time.Now()
		e.dnsCache.PutExact(ip, domain, now)
		e.notifyDomain(ip, domain)
	}); err == nil {
		e.mu.Lock()
		e.etwDNS = sub
		e.etwErr = ""
		e.mu.Unlock()
		e.etwActive.Store(true)
	} else {
		e.mu.Lock()
		e.etwErr = err.Error()
		e.mu.Unlock()
		e.etwActive.Store(false)
	}

	srv := bridge.NewServer(
		bridge.DefaultAddr,
		func(p bridge.BrowserEventPayload, reason model.BlockReason) {
			e.IngestBrowserEvent(p, reason, time.Now())
		},
		func(ip, host string) {
			e.IngestBrowserDNS(ip, host, time.Now())
		},
	)
	if err := srv.Start(); err == nil {
		e.mu.Lock()
		e.bridgeSrv = srv
		e.bridgeErr = ""
		e.mu.Unlock()
		e.bridgeActive.Store(true)
	} else {
		e.mu.Lock()
		e.bridgeErr = err.Error()
		e.mu.Unlock()
		e.bridgeActive.Store(false)
	}

	e.syncInterfaces()

	e.wg.Add(4 + ptrWorkers + dnsAssistWorkers)
	go e.interfaceRefreshLoop()
	go e.dnsCacheRefreshLoop()
	go e.tcpTableWatcherLoop()
	go e.sweeperLoop()
	for i := 0; i < ptrWorkers; i++ {
		go e.ptrWorkerLoop()
	}
	for i := 0; i < dnsAssistWorkers; i++ {
		go e.dnsAssistWorkerLoop()
	}

	e.notifyStatus()
	return nil
}

// Stop halts all packet capture, ETW tracing, and background polling goroutines cleanly.
func (e *Engine) Stop() {
	if !e.running.Load() {
		return
	}
	e.stopOnce.Do(func() {
		e.running.Store(false)
		if e.stopCh != nil {
			close(e.stopCh)
		}
		e.mu.Lock()
		sub := e.etwDNS
		e.etwDNS = nil
		bSrv := e.bridgeSrv
		e.bridgeSrv = nil
		e.mu.Unlock()
		if sub != nil {
			sub.Stop()
		}
		if bSrv != nil {
			bSrv.Stop()
		}
		e.etwActive.Store(false)
		e.bridgeActive.Store(false)
		e.closeAllSockets()
		e.wg.Wait()
		e.activeIfs.Store(0)
		e.notifyStatus()
	})
}

func (e *Engine) seedOSDNS(now time.Time) {
	for ip, host := range winnet.LoadHostsFile() {
		e.dnsCache.PutExact(ip, host, now)
		e.osCacheMappings.Add(1)
	}
	for ip, host := range winnet.ReadWindowsDNSCache() {
		e.dnsCache.PutExact(ip, host, now)
		e.osCacheMappings.Add(1)
	}
}

func (e *Engine) dnsCacheRefreshLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			now := time.Now()
			for ip, host := range winnet.ReadWindowsDNSCache() {
				e.dnsCache.PutExact(ip, host, now)
				e.osCacheMappings.Add(1)
				e.notifyDomain(ip, host)
			}
		}
	}
}

func (e *Engine) notifyStatus() {
	if e.onStatus != nil {
		e.onStatus(e.StatusText())
	}
}

func (e *Engine) closeAllSockets() {
	e.sockMu.Lock()
	for ip, fd := range e.sockets {
		_ = syscall.Closesocket(fd)
		delete(e.sockets, ip)
	}
	e.localIPs = make(map[string]struct{})
	e.sockMu.Unlock()
	e.activeIfs.Store(0)
}

func (e *Engine) interfaceRefreshLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			srv := bridge.NewServer(
		bridge.DefaultAddr,
		func(p bridge.BrowserEventPayload, reason model.BlockReason) {
			e.IngestBrowserEvent(p, reason, time.Now())
		},
		func(ip, host string) {
			e.IngestBrowserDNS(ip, host, time.Now())
		},
	)
	if err := srv.Start(); err == nil {
		e.mu.Lock()
		e.bridgeSrv = srv
		e.bridgeErr = ""
		e.mu.Unlock()
		e.bridgeActive.Store(true)
	} else {
		e.mu.Lock()
		e.bridgeErr = err.Error()
		e.mu.Unlock()
		e.bridgeActive.Store(false)
	}

	e.syncInterfaces()
		}
	}
}

func (e *Engine) syncInterfaces() {
	ips := discoverLocalIPv4s()

	e.sockMu.Lock()
	newLocalMap := make(map[string]struct{}, len(ips))
	for _, ip := range ips {
		newLocalMap[ip] = struct{}{}
	}
	e.localIPs = newLocalMap

	// Close sockets for removed interfaces.
	for ip, fd := range e.sockets {
		if _, ok := newLocalMap[ip]; !ok {
			_ = syscall.Closesocket(fd)
			delete(e.sockets, ip)
		}
	}

	var toStart []string
	for _, ip := range ips {
		if _, exists := e.sockets[ip]; !exists {
			toStart = append(toStart, ip)
		}
	}
	e.sockMu.Unlock()

	for _, ip := range toStart {
		if !e.running.Load() {
			return
		}
		fd, err := openRawSocket(ip)
		if err != nil {
			continue
		}
		e.sockMu.Lock()
		if !e.running.Load() {
			_ = syscall.Closesocket(fd)
			e.sockMu.Unlock()
			return
		}
		e.sockets[ip] = fd
		e.sockMu.Unlock()

		e.wg.Add(1)
		go e.readSocketLoop(ip, fd)
	}

	e.sockMu.Lock()
	count := len(e.sockets)
	e.sockMu.Unlock()
	prev := e.activeIfs.Swap(int32(count))
	if int(prev) != count {
		e.notifyStatus()
	}
}

func (e *Engine) readSocketLoop(bindIP string, fd syscall.Handle) {
	defer e.wg.Done()
	buf := make([]byte, 65536)

	for e.running.Load() {
		n, _, err := syscall.Recvfrom(fd, buf, 0)
		if err != nil || n <= 0 {
			if !e.running.Load() {
				return
			}
			// Socket closed or interface dropped.
			e.sockMu.Lock()
			if cur, ok := e.sockets[bindIP]; ok && cur == fd {
				_ = syscall.Closesocket(fd)
				delete(e.sockets, bindIP)
			}
			count := len(e.sockets)
			e.sockMu.Unlock()
			e.activeIfs.Store(int32(count))
			e.notifyStatus()
			return
		}

		e.sockMu.Lock()
		localSet := e.localIPs
		e.sockMu.Unlock()

		e.HandlePacket(localSet, buf[:n], time.Now())
	}
}

func discoverLocalIPv4s() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, iface := range ifaces {
		if (iface.Flags & net.FlagUp) == 0 {
			continue
		}
		if (iface.Flags & net.FlagLoopback) != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			ip4 := ip.To4()
			if ip4 == nil || model.IsAlwaysIgnoredIP(ip4) {
				continue
			}
			s := ip4.String()
			if _, ok := seen[s]; !ok {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	return out
}

func openRawSocket(ipStr string) (syscall.Handle, error) {
	ip4 := net.ParseIP(ipStr).To4()
	if ip4 == nil {
		return syscall.InvalidHandle, fmt.Errorf("invalid IPv4: %s", ipStr)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return syscall.InvalidHandle, err
	}

	sa := &syscall.SockaddrInet4{Port: 0}
	copy(sa.Addr[:], ip4)
	if err := syscall.Bind(fd, sa); err != nil {
		_ = syscall.Closesocket(fd)
		return syscall.InvalidHandle, err
	}

	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvBuf, defaultRcvBuf)

	var opt uint32 = 1 // RCVALL_ON
	var bytesReturned uint32
	if err := syscall.WSAIoctl(
		fd,
		sioRcvAll,
		(*byte)(unsafe.Pointer(&opt)),
		uint32(unsafe.Sizeof(opt)),
		nil,
		0,
		&bytesReturned,
		nil,
		0,
	); err != nil {
		_ = syscall.Closesocket(fd)
		return syscall.InvalidHandle, err
	}
	return fd, nil
}

// HandlePacket processes a single raw IPv4 packet against the flow state machine.
// It is exported so unit tests can drive packet sequences deterministically.
func (e *Engine) HandlePacket(localIPs map[string]struct{}, pkt []byte, now time.Time) {
	ip4, ok := packet.ParseIPv4(pkt)
	if !ok {
		return
	}
	srcStr := ip4.SrcIP.String()
	dstStr := ip4.DstIP.String()
	_, srcLocal := localIPs[srcStr]
	_, dstLocal := localIPs[dstStr]

	if srcLocal == dstLocal {
		// Either host-internal traffic (both local) or unrelated traffic (neither local).
		return
	}
	if srcLocal {
		e.outboundPkts.Add(1)
	} else if dstLocal {
		e.inboundPkts.Add(1)
	}

	switch ip4.Protocol {
	case packet.ProtoTCP:
		tp, ok := packet.ParseTCP(ip4.Payload)
		if !ok {
			return
		}
		if srcLocal {
			e.handleOutboundTCP(srcStr, ip4.DstIP, dstStr, tp, now)
		} else {
			e.handleInboundTCP(dstStr, ip4.SrcIP, srcStr, tp, now)
		}
	case packet.ProtoICMP:
		if dstLocal {
			e.handleInboundICMP(srcStr, ip4.Payload, now)
		}
	case packet.ProtoUDP:
		up, ok := packet.ParseUDP(ip4.Payload)
		if !ok {
			return
		}
		if srcLocal && up.DstPort == 53 {
			e.handleOutboundDNS(dstStr, up, now)
		} else if dstLocal && up.SrcPort == 53 {
			e.handleInboundDNS(srcStr, up, now)
		} else if srcLocal && !model.IsAlwaysIgnoredIP(ip4.DstIP) && len(up.Payload) >= 24 && (up.Payload[0]&0xC0) == 0xC0 {
			e.handleOutboundQUIC(dstStr, up.Payload, now)
		}
	}
}

func (e *Engine) handleOutboundTCP(localIP string, dstIP net.IP, remoteIP string, tp packet.TCPPacket, now time.Time) {
	if model.IsAlwaysIgnoredIP(dstIP) {
		return
	}
	key := flowKey{
		localIP:    localIP,
		localPort:  tp.SrcPort,
		remoteIP:   remoteIP,
		remotePort: tp.DstPort,
	}

	isSynOnly := (tp.Flags&packet.TCPFlagSYN) != 0 && (tp.Flags&packet.TCPFlagACK) == 0
	if isSynOnly {
		var needPID bool
		var needPTR bool
		e.mu.Lock()
		f, exists := e.flows[key]
		if !exists {
			dom := e.dnsCache.Lookup(remoteIP, now)
			f = &tcpFlow{
				state:        stateSynSent,
				firstSynAt:   now,
				lastActiveAt: now,
				synCount:     1,
				domain:       dom,
			}
			e.flows[key] = f
			needPID = true
			needPTR = (dom == "")
		} else if f.state == stateSynSent {
			f.synCount++
			f.lastActiveAt = now
			if f.pid == 0 {
				needPID = true
			}
			if f.domain == "" {
				needPTR = true
			}
		} else {
			f.lastActiveAt = now
		}
		e.mu.Unlock()

		if needPTR {
			e.requestPTR(remoteIP, now)
		}

		if needPID {
			if pid, ok := e.tcpLookup(localIP, tp.SrcPort, remoteIP, tp.DstPort); ok {
				name, fullPath := e.resolver.Resolve(pid)
				e.mu.Lock()
				if cur, ok := e.flows[key]; ok && cur.pid == 0 {
					cur.pid = pid
					cur.procName = name
					cur.procPath = fullPath
				}
				e.mu.Unlock()
			}
		}
		return
	}

	var sni string
	var isHTTPConnect bool
	if len(tp.Payload) > 0 {
		sni = packet.ExtractTLSSNI(tp.Payload)
		if sni == "" {
			sni, isHTTPConnect = packet.ExtractHTTPInfo(tp.Payload)
		}
		if sni != "" && !isHTTPConnect {
			e.dnsCache.PutExact(remoteIP, sni, now)
			e.sniMappings.Add(1)
			e.notifyDomain(remoteIP, sni)
		}
	}

	if (tp.Flags&packet.TCPFlagACK) != 0 || len(tp.Payload) > 0 {
		var reassembledSNI string
		isTLSStart := len(tp.Payload) >= 2 && tp.Payload[0] == 0x16 && tp.Payload[1] == 0x03

		e.mu.Lock()
		f, ok := e.flows[key]
		if !ok && isTLSStart {
			f = &tcpFlow{
				state:         stateEstablished,
				firstSynAt:    now,
				establishedAt: now,
				lastActiveAt:  now,
				domain:        e.dnsCache.Lookup(remoteIP, now),
			}
			e.flows[key] = f
			ok = true
		}
		if ok {
			f.lastActiveAt = now
			// Outbound ACK or payload proves the handshake completed even if inbound SYN-ACK was missed.
			if f.state == stateSynSent {
				f.state = stateEstablished
				f.establishedAt = now
			}
			if len(tp.Payload) > 0 && f.state == stateEstablished {
				f.clientDataSent = true
			}
			if sni != "" {
				f.domain = sni
				f.sniExtracted = true
				f.tlsBuf = nil
				f.tlsHasBase = false
			} else if len(tp.Payload) > 0 && !f.sniExtracted {
				if !f.tlsHasBase && isTLSStart {
					f.tlsBaseSeq = tp.Seq
					f.tlsHasBase = true
					f.tlsBuf = make([]byte, tlsReassemblyBufCap)
				}
				if f.tlsHasBase {
					rel := int(int32(tp.Seq - f.tlsBaseSeq))
					if rel >= 0 && rel < len(f.tlsBuf) {
						n := copy(f.tlsBuf[rel:], tp.Payload)
						if rel+n > f.tlsMaxEnd {
							f.tlsMaxEnd = rel + n
						}
						if extracted := packet.ExtractTLSSNI(f.tlsBuf[:f.tlsMaxEnd]); extracted != "" {
							f.domain = extracted
							f.sniExtracted = true
							f.tlsBuf = nil
							f.tlsHasBase = false
							reassembledSNI = extracted
						}
					}
				}
			}
		}
		e.mu.Unlock()

		if reassembledSNI != "" {
			e.dnsCache.PutExact(remoteIP, reassembledSNI, now)
			e.sniMappings.Add(1)
			e.notifyDomain(remoteIP, reassembledSNI)
		}
	}
}

func (e *Engine) handleOutboundQUIC(remoteIP string, payload []byte, now time.Time) {
	info, ok := packet.DecryptQUICInitial(payload)
	if !ok {
		return
	}
	qkey := remoteIP + "|" + hex.EncodeToString(info.DCID)

	var extracted string
	e.mu.Lock()
	qa, exists := e.quicFlows[qkey]
	if !exists {
		qa = &quicCryptoAsm{
			buf:      make([]byte, tlsReassemblyBufCap),
			lastSeen: now,
		}
		e.quicFlows[qkey] = qa
	}
	if !qa.done {
		qa.lastSeen = now
		if qa.buf == nil {
			qa.buf = make([]byte, tlsReassemblyBufCap)
		}
		for _, fr := range info.CryptoFrames {
			if fr.Offset < uint64(len(qa.buf)) {
				n := copy(qa.buf[int(fr.Offset):], fr.Data)
				if int(fr.Offset)+n > qa.maxEnd {
					qa.maxEnd = int(fr.Offset) + n
				}
			}
		}
		if sni := packet.ExtractTLSSNIFromHandshake(qa.buf[:qa.maxEnd]); sni != "" {
			qa.done = true
			qa.buf = nil
			extracted = sni
		}
	}
	e.mu.Unlock()

	if extracted != "" {
		e.dnsCache.PutExact(remoteIP, extracted, now)
		e.quicMappings.Add(1)
		e.notifyDomain(remoteIP, extracted)
	}
}

func (e *Engine) handleInboundTCP(localIP string, srcIP net.IP, remoteIP string, tp packet.TCPPacket, now time.Time) {
	if model.IsAlwaysIgnoredIP(srcIP) {
		return
	}
	key := flowKey{
		localIP:    localIP,
		localPort:  tp.DstPort,
		remoteIP:   remoteIP,
		remotePort: tp.SrcPort,
	}

	isSynAck := (tp.Flags&packet.TCPFlagSYN) != 0 && (tp.Flags&packet.TCPFlagACK) != 0
	if isSynAck {
		e.mu.Lock()
		if f, ok := e.flows[key]; ok && f.state == stateSynSent {
			f.state = stateEstablished
			f.establishedAt = now
			f.lastActiveAt = now
		}
		e.mu.Unlock()
		return
	}

	if (tp.Flags & packet.TCPFlagRST) != 0 {
		var emit *model.BlockEvent
		e.mu.Lock()
		if f, ok := e.flows[key]; ok && !f.reported {
			f.lastActiveAt = now
			domain := f.domain
			if domain == "" {
				domain = e.dnsCache.Lookup(remoteIP, now)
			}
			switch {
			case f.state == stateSynSent:
				f.reported = true
				if w, wok := e.tcpSynMap[key]; wok {
					w.reported = true
				}
				emit = &model.BlockEvent{
					Timestamp:   now,
					Reason:      model.ReasonSynRst,
					Protocol:    "TCP",
					LocalIP:     localIP,
					LocalPort:   tp.DstPort,
					DstIP:       remoteIP,
					DstPort:     tp.SrcPort,
					Domain:      domain,
					ProcessName: f.procName,
					PID:         f.pid,
					ProcessPath: f.procPath,
					SynRetries:  f.synCount,
					Source:      "raw_socket",
					Detail:      "TCP SYN 직후 RST 수신 (방화벽 REJECT 또는 포트 닫힘)",
				}
			case f.state == stateEstablished && f.clientDataSent && !f.serverDataRecv && now.Sub(f.establishedAt) <= defaultDpiWindow:
				f.reported = true
				emit = &model.BlockEvent{
					Timestamp:   now,
					Reason:      model.ReasonDpiRst,
					Protocol:    "TCP",
					LocalIP:     localIP,
					LocalPort:   tp.DstPort,
					DstIP:       remoteIP,
					DstPort:     tp.SrcPort,
					Domain:      domain,
					ProcessName: f.procName,
					PID:         f.pid,
					ProcessPath: f.procPath,
					SynRetries:  f.synCount,
					Source:      "raw_socket",
					Detail:      "연결 직후 요청 전송 후 서버 응답 없이 강제 RST (L7/DPI 차단 추정)",
				}
			}
		}
		e.mu.Unlock()

		if emit != nil {
			e.fillProcessIfMissing(emit)
			e.emitEvent(*emit, now)
		}
		return
	}

	if len(tp.Payload) > 0 {
		e.mu.Lock()
		if f, ok := e.flows[key]; ok && f.state == stateEstablished {
			f.serverDataRecv = true
			f.lastActiveAt = now
		}
		e.mu.Unlock()
	}
}

func (e *Engine) handleInboundICMP(responderIP string, payload []byte, now time.Time) {
	ic, ok := packet.ParseICMPUnreachable(payload)
	if !ok {
		return
	}
	if model.IsAlwaysIgnoredIP(ic.OrigDstIP) {
		return
	}
	origLocalIP := ic.OrigSrcIP.String()
	origDstIP := ic.OrigDstIP.String()

	protoName := fmt.Sprintf("PROTO:%d", ic.OrigProto)
	switch ic.OrigProto {
	case packet.ProtoTCP:
		protoName = "TCP"
	case packet.ProtoUDP:
		protoName = "UDP"
	}

	key := flowKey{
		localIP:    origLocalIP,
		localPort:  ic.OrigSrcPort,
		remoteIP:   origDstIP,
		remotePort: ic.OrigDstPort,
	}

	var procName, procPath, domain string
	var pid uint32
	e.mu.Lock()
	if f, exists := e.flows[key]; exists {
		f.reported = true
		procName = f.procName
		procPath = f.procPath
		pid = f.pid
		domain = f.domain
	}
	if w, wok := e.tcpSynMap[key]; wok {
		w.reported = true
	}
	e.mu.Unlock()

	if domain == "" {
		domain = e.dnsCache.Lookup(origDstIP, now)
	}

	ev := model.BlockEvent{
		Timestamp:   now,
		Reason:      model.ReasonIcmpBlocked,
		Protocol:    protoName,
		LocalIP:     origLocalIP,
		LocalPort:   ic.OrigSrcPort,
		DstIP:       origDstIP,
		DstPort:     ic.OrigDstPort,
		Domain:      domain,
		ProcessName: procName,
		PID:         pid,
		ProcessPath: procPath,
		Source:      "raw_socket",
		Detail:      fmt.Sprintf("%s (응답 장비: %s)", ic.CodeDesc, responderIP),
	}
	if ev.PID == 0 && ic.OrigProto == packet.ProtoTCP {
		e.fillProcessIfMissing(&ev)
	}
	e.emitEvent(ev, now)
}

func (e *Engine) handleOutboundDNS(serverIP string, up packet.UDPPacket, now time.Time) {
	msg, ok := packet.ParseDNS(up.Payload)
	if !ok || msg.IsResponse || msg.QName == "" {
		return
	}
	k := dnsKey{
		serverIP: serverIP,
		srcPort:  up.SrcPort,
		txID:     msg.TxID,
	}
	e.mu.Lock()
	e.dnsPending[k] = &dnsQuery{
		domain:   msg.QName,
		serverIP: serverIP,
		srcPort:  up.SrcPort,
		sentAt:   now,
	}
	e.mu.Unlock()
}

func (e *Engine) handleInboundDNS(serverIP string, up packet.UDPPacket, now time.Time) {
	msg, ok := packet.ParseDNS(up.Payload)
	if !ok || !msg.IsResponse {
		return
	}
	k := dnsKey{
		serverIP: serverIP,
		srcPort:  up.DstPort,
		txID:     msg.TxID,
	}

	var pendingDomain string
	e.mu.Lock()
	if q, exists := e.dnsPending[k]; exists {
		pendingDomain = q.domain
		delete(e.dnsPending, k)
	}
	e.mu.Unlock()

	domain := msg.QName
	if domain == "" {
		domain = pendingDomain
	}

	if msg.RCode == 0 {
		for _, ansIP := range msg.Answers {
			ipStr := ansIP.String()
			e.dnsCache.PutExact(ipStr, domain, now)
			e.notifyDomain(ipStr, domain)
		}
		return
	}

	if (msg.RCode == 5 || msg.RCode == 2) && e.IncludeDNS() {
		rcodeDesc := "REFUSED"
		if msg.RCode == 2 {
			rcodeDesc = "SERVFAIL"
		}
		e.emitEvent(model.BlockEvent{
			Timestamp: now,
			Reason:    model.ReasonDnsBlocked,
			Protocol:  "UDP",
			LocalPort: up.DstPort,
			DstIP:     serverIP,
			DstPort:   53,
			Domain:    domain,
			Source:    "raw_socket",
			Detail:    fmt.Sprintf("DNS 응답 차단 (RCODE=%d: %s)", msg.RCode, rcodeDesc),
		}, now)
	}
}

func (e *Engine) tcpTableWatcherLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.PollTCPTable(time.Now())
		}
	}
}

// PollTCPTable inspects a snapshot of the Windows TCP table for stalled SYN_SENT sockets.
// Exported for testing.
func (e *Engine) PollTCPTable(now time.Time) {
	entries, err := e.tcpSnapshot()
	if err != nil {
		return
	}
	synTimeout := e.SynTimeout()

	activeKeys := make(map[flowKey]uint32)
	for _, entry := range entries {
		if entry.State != winnet.TCPStateSynSent {
			continue
		}
		rip := net.ParseIP(entry.RemoteIP)
		if model.IsAlwaysIgnoredIP(rip) {
			continue
		}
		k := flowKey{
			localIP:    entry.LocalIP,
			localPort:  entry.LocalPort,
			remoteIP:   entry.RemoteIP,
			remotePort: entry.RemotePort,
		}
		activeKeys[k] = entry.PID
	}

	var toEmit []model.BlockEvent
	var ptrTargets []string
	e.mu.Lock()
	for k := range e.tcpSynMap {
		if _, ok := activeKeys[k]; !ok {
			delete(e.tcpSynMap, k)
		}
	}

	for k, pid := range activeKeys {
		w, exists := e.tcpSynMap[k]
		if !exists {
			w = &tcpSynWatch{
				firstSeen: now,
				pid:       pid,
			}
			// If raw socket already observed and reported this flow, mark reported.
			if f, fok := e.flows[k]; fok && f.reported {
				w.reported = true
			}
			e.tcpSynMap[k] = w
			if !e.dnsCache.HasExact(k.remoteIP, now) {
				ptrTargets = append(ptrTargets, k.remoteIP)
			}
			continue
		}

		if w.reported {
			continue
		}
		if f, fok := e.flows[k]; fok {
			if f.reported {
				w.reported = true
				continue
			}
			// Let raw-socket sweeper report IPv4 flows it already tracks,
			// unless raw socket didn't finish within timeout + 500ms.
			if now.Sub(w.firstSeen) < synTimeout+500*time.Millisecond {
				continue
			}
			f.reported = true
		}

		if now.Sub(w.firstSeen) >= synTimeout {
			w.reported = true
			name, fullPath := e.resolver.Resolve(pid)
			toEmit = append(toEmit, model.BlockEvent{
				Timestamp:   now,
				Reason:      model.ReasonSynDrop,
				Protocol:    "TCP",
				LocalIP:     k.localIP,
				LocalPort:   k.localPort,
				DstIP:       k.remoteIP,
				DstPort:     k.remotePort,
				Domain:      e.dnsCache.Lookup(k.remoteIP, now),
				ProcessName: name,
				PID:         pid,
				ProcessPath: fullPath,
				SynRetries:  1,
				Source:      "tcp_table",
				Detail:      fmt.Sprintf("TCP SYN_SENT 상태 지속 (%.1fs 경과, 응답 없음)", now.Sub(w.firstSeen).Seconds()),
			})
		}
	}
	e.mu.Unlock()

	for _, ip := range ptrTargets {
		e.requestPTR(ip, now)
	}
	for _, ev := range toEmit {
		e.emitEvent(ev, now)
	}
}

func (e *Engine) sweeperLoop() {
	defer e.wg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-e.stopCh:
			return
		case <-ticker.C:
			e.Sweep(time.Now())
		}
	}
}

// Sweep checks pending SYN flows and DNS queries for timeouts and prunes stale entries.
// Exported for deterministic unit tests.
func (e *Engine) Sweep(now time.Time) {
	synTimeout := e.SynTimeout()
	includeDNS := e.IncludeDNS()

	var toEmit []model.BlockEvent
	var assistDomains []string
	inboundSeen := e.inboundPkts.Load() > 0

	e.mu.Lock()
	for k, f := range e.flows {
		if f.state == stateSynSent && !f.reported {
			age := now.Sub(f.firstSynAt)
			if age >= synTimeout || (f.synCount >= 2 && age >= 3*time.Second) {
				f.reported = true
				if w, wok := e.tcpSynMap[k]; wok {
					w.reported = true
				}
				domain := f.domain
				if domain == "" {
					domain = e.dnsCache.Lookup(k.remoteIP, now)
				}
				toEmit = append(toEmit, model.BlockEvent{
					Timestamp:   now,
					Reason:      model.ReasonSynDrop,
					Protocol:    "TCP",
					LocalIP:     k.localIP,
					LocalPort:   k.localPort,
					DstIP:       k.remoteIP,
					DstPort:     k.remotePort,
					Domain:      domain,
					ProcessName: f.procName,
					PID:         f.pid,
					ProcessPath: f.procPath,
					SynRetries:  f.synCount,
					Source:      "raw_socket",
					Detail:      fmt.Sprintf("TCP SYN 응답 없음 (%d회 시도, %.1fs 경과)", f.synCount, age.Seconds()),
				})
			}
		}
		if now.Sub(f.lastActiveAt) > flowStaleTTL {
			delete(e.flows, k)
		}
	}

	for qk, qa := range e.quicFlows {
		if now.Sub(qa.lastSeen) > quicFlowTTL {
			delete(e.quicFlows, qk)
		}
	}

	for dk, q := range e.dnsPending {
		age := now.Sub(q.sentAt)
		if !q.assisted && age >= dnsAssistDelay {
			q.assisted = true
			assistDomains = append(assistDomains, q.domain)
		}
		if age >= defaultDnsTimeout {
			delete(e.dnsPending, dk)
			if includeDNS && inboundSeen {
				toEmit = append(toEmit, model.BlockEvent{
					Timestamp: now,
					Reason:    model.ReasonDnsBlocked,
					Protocol:  "UDP",
					LocalPort: q.srcPort,
					DstIP:     q.serverIP,
					DstPort:   53,
					Domain:    q.domain,
					Source:    "raw_socket",
					Detail:    "DNS 응답 없음 (타임아웃)",
				})
			}
		}
	}

	for dk, lastAt := range e.dedupMap {
		if now.Sub(lastAt) > defaultDedupWindow {
			delete(e.dedupMap, dk)
		}
	}
	for ip, triedAt := range e.ptrTried {
		if now.Sub(triedAt) > ptrCooldown {
			delete(e.ptrTried, ip)
		}
	}
	for dom, triedAt := range e.dnsAssistTried {
		if now.Sub(triedAt) > dnsAssistCooldown {
			delete(e.dnsAssistTried, dom)
		}
	}
	e.mu.Unlock()

	for _, dom := range assistDomains {
		e.requestDNSAssist(dom, now)
	}
	for _, ev := range toEmit {
		e.fillProcessIfMissing(&ev)
		e.emitEvent(ev, now)
	}
}

func (e *Engine) fillProcessIfMissing(ev *model.BlockEvent) {
	if ev.PID != 0 || ev.Protocol != "TCP" {
		return
	}
	if pid, ok := e.tcpLookup(ev.LocalIP, ev.LocalPort, ev.DstIP, ev.DstPort); ok {
		ev.PID = pid
		ev.ProcessName, ev.ProcessPath = e.resolver.Resolve(pid)
	}
}

func (e *Engine) emitEvent(ev model.BlockEvent, now time.Time) {
	if dst := net.ParseIP(ev.DstIP); dst != nil {
		if model.IsAlwaysIgnoredIP(dst) {
			return
		}
		if e.ExcludePrivate() && model.IsPrivateIP(dst) {
			return
		}
	}

	if ev.Domain == "" {
		ev.Domain = e.dnsCache.Lookup(ev.DstIP, now)
	}
	if ev.Domain == "" {
		e.requestPTR(ev.DstIP, now)
	}

	dk := dedupKey{
		reason:   ev.Reason,
		dstIP:    ev.DstIP,
		dstPort:  ev.DstPort,
		procName: ev.ProcessName,
	}
	if ev.DstIP == "" {
		dk.domain = ev.Domain
	}

	e.mu.Lock()
	if lastAt, exists := e.dedupMap[dk]; exists && now.Sub(lastAt) < defaultDedupWindow {
		e.mu.Unlock()
		return
	}
	e.dedupMap[dk] = now
	e.mu.Unlock()

	if e.onEvent != nil {
		e.onEvent(ev)
	}
}

// IngestBrowserDNS records an exact IP-to-domain mapping reported by the browser companion extension.
func (e *Engine) IngestBrowserDNS(ip string, domain string, now time.Time) {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if parsed == nil || domain == "" {
		return
	}
	if ip4 := parsed.To4(); ip4 != nil {
		parsed = ip4
	}
	if model.IsAlwaysIgnoredIP(parsed) {
		return
	}
	ipStr := parsed.String()
	e.dnsCache.PutExact(ipStr, domain, now)
	e.browserDNSMappings.Add(1)
	e.notifyDomain(ipStr, domain)
}

// IngestBrowserEvent processes a blocked request reported by the browser companion extension,
// resolving destination IPs when needed so matching OS SYN_DROP rows are also backfilled.
func (e *Engine) IngestBrowserEvent(p bridge.BrowserEventPayload, reason model.BlockReason, now time.Time) {
	host := strings.TrimSuffix(strings.TrimSpace(p.Host), ".")
	var parsedURL *url.URL
	if p.URL != "" {
		if u, err := url.Parse(p.URL); err == nil {
			parsedURL = u
			if host == "" {
				host = strings.TrimSuffix(strings.TrimSpace(u.Hostname()), ".")
			}
		}
	}

	var ipStr string
	if p.IP != "" {
		if parsed := net.ParseIP(strings.TrimSpace(p.IP)); parsed != nil {
			if ip4 := parsed.To4(); ip4 != nil {
				parsed = ip4
			}
			if !model.IsAlwaysIgnoredIP(parsed) {
				ipStr = parsed.String()
			}
		}
	}

	if ipStr != "" && host != "" {
		e.IngestBrowserDNS(ipStr, host, now)
	} else if ipStr == "" && host != "" && reason != model.ReasonBrowserDNS && e.hostLookup != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 800*time.Millisecond)
		addrs, err := e.hostLookup(ctx, host)
		cancel()
		if err == nil {
			for _, a := range addrs {
				ip := a.IP
				if ip4 := ip.To4(); ip4 != nil {
					ip = ip4
				}
				if model.IsAlwaysIgnoredIP(ip) {
					continue
				}
				resolved := ip.String()
				if ipStr == "" {
					ipStr = resolved
				}
				e.IngestBrowserDNS(resolved, host, now)
			}
		}
	}

	port := p.Port
	proto := "HTTP"
	if parsedURL != nil {
		scheme := strings.ToLower(parsedURL.Scheme)
		if scheme == "https" || scheme == "wss" {
			proto = "HTTPS"
			if port == 0 {
				port = 443
			}
		} else if port == 0 && (scheme == "http" || scheme == "ws") {
			port = 80
		}
	}

	procName := strings.TrimSpace(p.Browser)
	if procName == "" {
		procName = "browser"
	}

	uStr := p.URL
	if len(uStr) > 220 {
		uStr = uStr[:217] + "..."
	}
	detail := fmt.Sprintf("[%s] %s", p.Error, uStr)
	if p.Initiator != "" {
		detail += fmt.Sprintf(" (호출: %s)", p.Initiator)
	}

	e.browserEvents.Add(1)
	e.emitEvent(model.BlockEvent{
		Timestamp:   now,
		Reason:      reason,
		Protocol:    proto,
		DstIP:       ipStr,
		DstPort:     port,
		Domain:      host,
		ProcessName: procName,
		Source:      "browser_ext",
		Detail:      detail,
	}, now)
}

func (e *Engine) notifyDomain(ip string, domain string) {
	if e.onDomain != nil && ip != "" && domain != "" {
		e.onDomain(ip, domain)
	}
}

func (e *Engine) requestPTR(ip string, now time.Time) {
	if !e.EnablePTR() || ip == "" {
		return
	}
	if parsed := net.ParseIP(ip); model.IsAlwaysIgnoredIP(parsed) {
		return
	}
	if e.dnsCache.HasExact(ip, now) {
		return
	}

	e.mu.Lock()
	if lastAt, tried := e.ptrTried[ip]; tried && now.Sub(lastAt) < ptrCooldown {
		e.mu.Unlock()
		return
	}
	e.ptrTried[ip] = now
	e.mu.Unlock()

	select {
	case e.ptrCh <- ip:
	default:
	}
}

func (e *Engine) ptrWorkerLoop() {
	defer e.wg.Done()
	for {
		select {
		case <-e.stopCh:
			return
		case ip := <-e.ptrCh:
			e.resolvePTR(ip)
		}
	}
}

func (e *Engine) resolvePTR(ip string) {
	if !e.EnablePTR() || e.ptrLookup == nil {
		return
	}
	now := time.Now()
	if e.dnsCache.HasExact(ip, now) {
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), ptrLookupTimeout)
	names, err := e.ptrLookup(ctx, ip)
	cancel()
	if err != nil || len(names) == 0 {
		return
	}

	host := strings.TrimSuffix(strings.TrimSpace(names[0]), ".")
	if host == "" {
		return
	}

	now = time.Now()
	if e.dnsCache.HasExact(ip, now) {
		return
	}
	e.dnsCache.PutPTR(ip, host, now)
	if !e.dnsCache.HasExact(ip, now) {
		e.ptrMappings.Add(1)
		e.notifyDomain(ip, "PTR: "+host)
	}
}

func (e *Engine) requestDNSAssist(domain string, now time.Time) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" {
		return
	}
	e.mu.Lock()
	if lastAt, tried := e.dnsAssistTried[domain]; tried && now.Sub(lastAt) < dnsAssistCooldown {
		e.mu.Unlock()
		return
	}
	e.dnsAssistTried[domain] = now
	e.mu.Unlock()

	select {
	case e.dnsAssistCh <- domain:
	default:
	}
}

func (e *Engine) dnsAssistWorkerLoop() {
	defer e.wg.Done()
	for {
		select {
		case <-e.stopCh:
			return
		case domain := <-e.dnsAssistCh:
			e.resolveDNSAssist(domain)
		}
	}
}

func (e *Engine) resolveDNSAssist(domain string) {
	if e.hostLookup == nil || domain == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), dnsAssistTimeout)
	addrs, err := e.hostLookup(ctx, domain)
	cancel()
	if err != nil || len(addrs) == 0 {
		return
	}
	now := time.Now()
	for _, a := range addrs {
		ip := a.IP
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		if model.IsAlwaysIgnoredIP(ip) {
			continue
		}
		ipStr := ip.String()
		e.dnsCache.PutExact(ipStr, domain, now)
		e.dnsAssistMappings.Add(1)
		e.notifyDomain(ipStr, domain)
	}
}
