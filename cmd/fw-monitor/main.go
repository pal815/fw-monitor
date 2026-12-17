package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"fw-monitor/internal/gui"
	"fw-monitor/internal/logger"
	"fw-monitor/internal/model"
	"fw-monitor/internal/monitor"
	"fw-monitor/internal/winnet"
)

func main() {
	cliMode := flag.Bool("cli", false, "Run in console/CLI mode instead of GUI")
	noUACPrompt := flag.Bool("no-uac-prompt", false, "Skip UAC elevation prompt at startup")
	selfTest := flag.Bool("self-test", false, "Run non-admin diagnostic self-test and exit")
	timeoutSec := flag.Int("timeout", 4, "SYN timeout in seconds before flagging SYN_DROP")
	flag.Parse()

	if *timeoutSec < 1 {
		*timeoutSec = 1
	}
	synTimeout := time.Duration(*timeoutSec) * time.Second

	if *selfTest {
		if err := runSelfTest(synTimeout); err != nil {
			fmt.Fprintf(os.Stderr, "SELF-TEST FAILED: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("SELF-TEST PASSED")
		return
	}

	if *cliMode {
		runCLI(synTimeout)
		return
	}

	if err := gui.Run(gui.Options{
		SynTimeout:  synTimeout,
		NoUACPrompt: *noUACPrompt,
	}); err != nil {
		os.Exit(1)
	}
}

func runSelfTest(synTimeout time.Duration) error {
	entries, err := winnet.SnapshotTCP()
	if err != nil {
		return fmt.Errorf("SnapshotTCP: %w", err)
	}
	res := winnet.NewProcessResolver()
	name, path := res.Resolve(uint32(os.Getpid()))
	if name == "" || path == "" {
		return fmt.Errorf("ProcessResolver failed for PID %d", os.Getpid())
	}
	tmpDir, err := os.MkdirTemp("", "fw-monitor-selftest-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	csvLog, err := logger.NewAutoCSVLogger(tmpDir)
	if err != nil {
		return fmt.Errorf("NewAutoCSVLogger: %w", err)
	}
	if err := csvLog.Write(model.BlockEvent{
		Timestamp:   time.Now(),
		Reason:      model.ReasonSynDrop,
		Protocol:    "TCP",
		DstIP:       "93.184.216.34",
		DstPort:     443,
		Domain:      "example.com",
		ProcessName: name,
		PID:         uint32(os.Getpid()),
		ProcessPath: path,
		Source:      "self_test",
		Detail:      fmt.Sprintf("TCP entries=%d, timeout=%s", len(entries), synTimeout),
	}); err != nil {
		_ = csvLog.Close()
		return err
	}
	return csvLog.Close()
}

func runCLI(synTimeout time.Duration) {
	exe, _ := os.Executable()
	baseDir := filepath.Dir(exe)
	csvLog, err := logger.NewAutoCSVLogger(baseDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "CSV 로거 초기화 실패: %v\n", err)
	} else {
		defer csvLog.Close()
		fmt.Printf("CSV 자동 저장: %s\n", csvLog.Path())
	}

	var mu sync.Mutex
	summary := make(map[model.SummaryKey]*model.SummaryEntry)

	eng := monitor.NewEngine(monitor.Config{
		SynTimeout: synTimeout,
		IncludeDNS: true,
		OnStatus: func(s string) {
			fmt.Printf("[상태] %s\n", s)
		},
		OnEvent: func(ev model.BlockEvent) {
			if csvLog != nil {
				_ = csvLog.Write(ev)
			}
			fmt.Printf("[%s] %-12s %s:%d (%s) | %s | %s (PID %d) | %s\n",
				ev.Timestamp.Format("15:04:05"),
				ev.Reason,
				ev.DstIP,
				ev.DstPort,
				ev.Protocol,
				ev.Domain,
				ev.ProcessName,
				ev.PID,
				ev.Detail,
			)
			mu.Lock()
			k := model.SummaryKey{DstIP: ev.DstIP, DstPort: ev.DstPort, Protocol: ev.Protocol, Reason: ev.Reason}
			s, ok := summary[k]
			if !ok {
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
				summary[k] = s
			}
			s.Count++
			if s.Domain == "" && ev.Domain != "" {
				s.Domain = ev.Domain
			}
			if ev.ProcessName != "" {
				s.Processes[ev.ProcessName] = struct{}{}
			}
			s.LastSeen = ev.Timestamp
			s.LastDetail = ev.Detail
			mu.Unlock()
		},
	})

	_ = eng.Start()
	fmt.Println("모니터링 시작 (종료하려면 Ctrl+C)...")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh

	eng.Stop()

	mu.Lock()
	defer mu.Unlock()
	if len(summary) == 0 {
		fmt.Println("\n감지된 차단 이벤트가 없습니다.")
		return
	}
	list := make([]model.SummaryEntry, 0, len(summary))
	for _, v := range summary {
		list = append(list, *v)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Count > list[j].Count })
	fmt.Println("\n=== 방화벽 신청용 요약 ===")
	for _, s := range list {
		fmt.Printf("- %s:%d (%s) | %s | %s | %d회 | 프로세스: %s\n",
			s.DstIP, s.DstPort, s.Protocol, s.Reason, s.Domain, s.Count, s.ProcessesString())
	}
}
