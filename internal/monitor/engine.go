package monitor

import (
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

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
}

// Config configures the monitoring engine.
type Config struct {
	SynTimeout     time.Duration
	ExcludePrivate bool
	IncludeDNS     bool
	OnEvent        func(model.BlockEvent)
	OnStatus       func(string)
}

// Engine monitors network traffic via Windows raw sockets and TCP table snapshots
// in a 100% passive, read-only manner.
type Engine struct {
	synTimeout atomic.Int64 // nanoseconds
	exclPriv   atomic.Bool
	inclDNS    atomic.Bool
	running    atomic.Bool
	activeIfs  atomic.Int32
	isAdmin    bool

	onEvent  func(model.BlockEvent)
	onStatus func(string)

	dnsCache *DNSCache
	resolver *winnet.ProcessResolver

	tcpLookup   func(localIP string, localPort uint16, remoteIP string, remotePort uint16) (uint32, bool)
	tcpSnapshot func() ([]winnet.TCPEntry, error)

	mu         sync.Mutex
	flows      map[flowKey]*tcpFlow
	dnsPending map[dnsKey]dnsQuery
	tcpSynMap  map[flowKey]*tcpSynWatch
	dedupMap   map[dedupKey]time.Time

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
		isAdmin:     winnet.IsAdmin(),
		dnsCache:    NewDNSCache(),
		resolver:    winnet.NewProcessResolver(),
		tcpLookup:   winnet.LookupOwner,
		tcpSnapshot: winnet.SnapshotTCP,
		flows:       make(map[flowKey]*tcpFlow),
		dnsPending:  make(map[dnsKey]dnsQuery),
		tcpSynMap:   make(map[flowKey]*tcpSynWatch),
		dedupMap:    make(map[dedupKey]time.Time),
		sockets:     make(map[string]syscall.Handle),
		localIPs:    make(map[string]struct{}),
	}
	e.synTimeout.Store(int64(cfg.SynTimeout))
	e.exclPriv.Store(cfg.ExcludePrivate)
	e.inclDNS.Store(cfg.IncludeDNS)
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

// StatusText returns a human-readable Korean status string for the engine.
func (e *Engine) StatusText() string {
	if !e.running.Load() {
		return "중지됨"
	}
	n := e.ActiveInterfaces()
	if n > 0 {
		return fmt.Sprintf("감시 중 (Raw Socket %d개 + TCP 테이블)", n)
	}
	if !e.isAdmin {
		return "감시 중 (제한 모드: 관리자 권한 필요 — TCP 테이블만 감시)"
	}
	return "감시 중 (TCP 테이블 모드 — Raw Socket 바인딩 대기)"
}

// Start begins passive monitoring on active interfaces and the Windows TCP table.
func (e *Engine) Start() error {
	if e.running.Swap(true) {
		return nil
	}
	e.isAdmin = winnet.IsAdmin()
	e.stopCh = make(chan struct{})
	e.stopOnce = sync.Once{}

	e.syncInterfaces()

	e.wg.Add(3)
	go e.interfaceRefreshLoop()
	go e.tcpTableWatcherLoop()
	go e.sweeperLoop()

	e.notifyStatus()
	return nil
}

// Stop halts all packet capture and background polling goroutines cleanly.
func (e *Engine) Stop() {
	if !e.running.Load() {
		return
	}
	e.stopOnce.Do(func() {
		e.running.Store(false)
		if e.stopCh != nil {
			close(e.stopCh)
		}
		e.closeAllSockets()
		e.wg.Wait()
		e.activeIfs.Store(0)
		e.notifyStatus()
	})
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
		e.mu.Lock()
		f, exists := e.flows[key]
		if !exists {
			f = &tcpFlow{
				state:        stateSynSent,
				firstSynAt:   now,
				lastActiveAt: now,
				synCount:     1,
				domain:       e.dnsCache.Lookup(remoteIP, now),
			}
			e.flows[key] = f
			needPID = true
		} else if f.state == stateSynSent {
			f.synCount++
			f.lastActiveAt = now
			if f.pid == 0 {
				needPID = true
			}
		} else {
			f.lastActiveAt = now
		}
		e.mu.Unlock()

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

	if len(tp.Payload) > 0 {
		sni := packet.ExtractTLSSNI(tp.Payload)
		if sni == "" {
			sni = packet.ExtractHTTPHost(tp.Payload)
		}
		e.mu.Lock()
		if f, ok := e.flows[key]; ok {
			f.lastActiveAt = now
			if f.state == stateEstablished {
				f.clientDataSent = true
			}
			if sni != "" {
				f.domain = sni
			}
		}
		e.mu.Unlock()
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
	e.dnsPending[k] = dnsQuery{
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
			e.dnsCache.Put(ansIP.String(), domain, now)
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

	for dk, q := range e.dnsPending {
		if now.Sub(q.sentAt) >= defaultDnsTimeout {
			delete(e.dnsPending, dk)
			if includeDNS {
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
	e.mu.Unlock()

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

	dk := dedupKey{
		reason:   ev.Reason,
		dstIP:    ev.DstIP,
		dstPort:  ev.DstPort,
		procName: ev.ProcessName,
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
