package logger

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"fw-monitor/internal/model"
)

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

var eventCSVHeader = []string{
	"시각",
	"차단유형",
	"프로토콜",
	"로컬IP",
	"로컬포트",
	"대상IP",
	"대상포트",
	"도메인/SNI",
	"프로세스",
	"PID",
	"프로세스경로",
	"SYN재시도",
	"감지소스",
	"상세",
}

var summaryCSVHeader = []string{
	"대상IP",
	"포트",
	"프로토콜",
	"도메인/SNI",
	"차단유형",
	"차단횟수",
	"관련프로세스",
	"최초시각",
	"최근시각",
	"상세",
}

// AutoCSVLogger appends blocked events in real time to a timestamped CSV file with UTF-8 BOM.
type AutoCSVLogger struct {
	mu     sync.Mutex
	file   *os.File
	writer *csv.Writer
	path   string
}

// NewAutoCSVLogger creates <baseDir>/logs/blocked_YYYYMMDD_HHMMSS.csv and writes the header.
func NewAutoCSVLogger(baseDir string) (*AutoCSVLogger, error) {
	logsDir := filepath.Join(baseDir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return nil, fmt.Errorf("create logs dir: %w", err)
	}
	filename := fmt.Sprintf("blocked_%s.csv", time.Now().Format("20060102_150405"))
	fullPath := filepath.Join(logsDir, filename)

	f, err := os.Create(fullPath)
	if err != nil {
		return nil, fmt.Errorf("create csv file: %w", err)
	}
	if _, err := f.Write(utf8BOM); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write BOM: %w", err)
	}
	w := csv.NewWriter(f)
	if err := w.Write(eventCSVHeader); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("write header: %w", err)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &AutoCSVLogger{
		file:   f,
		writer: w,
		path:   fullPath,
	}, nil
}

// Path returns the full path to the active CSV log file.
func (l *AutoCSVLogger) Path() string {
	return l.path
}

// Write appends one BlockEvent row and flushes immediately.
func (l *AutoCSVLogger) Write(ev model.BlockEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return os.ErrClosed
	}
	if err := l.writer.Write(eventRow(ev)); err != nil {
		return err
	}
	l.writer.Flush()
	return l.writer.Error()
}

// Close flushes and closes the underlying CSV file.
func (l *AutoCSVLogger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	l.writer.Flush()
	err := l.file.Close()
	l.file = nil
	return err
}

func eventRow(ev model.BlockEvent) []string {
	return []string{
		ev.Timestamp.Format("2006-01-02 15:04:05.000"),
		string(ev.Reason),
		ev.Protocol,
		ev.LocalIP,
		strconv.FormatUint(uint64(ev.LocalPort), 10),
		ev.DstIP,
		strconv.FormatUint(uint64(ev.DstPort), 10),
		ev.Domain,
		ev.ProcessName,
		strconv.FormatUint(uint64(ev.PID), 10),
		ev.ProcessPath,
		strconv.Itoa(ev.SynRetries),
		ev.Source,
		ev.Detail,
	}
}

// ExportEventsCSV writes a slice of BlockEvent items to path with UTF-8 BOM.
func ExportEventsCSV(path string, events []model.BlockEvent) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := f.Write(utf8BOM); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write(eventCSVHeader); err != nil {
		return err
	}
	for _, ev := range events {
		if err := w.Write(eventRow(ev)); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}

// ExportSummaryCSV writes deduplicated SummaryEntry rows to path with UTF-8 BOM.
func ExportSummaryCSV(path string, entries []model.SummaryEntry) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	if _, err := f.Write(utf8BOM); err != nil {
		return err
	}
	w := csv.NewWriter(f)
	if err := w.Write(summaryCSVHeader); err != nil {
		return err
	}
	for _, s := range entries {
		row := []string{
			s.DstIP,
			strconv.FormatUint(uint64(s.DstPort), 10),
			s.Protocol,
			s.Domain,
			string(s.Reason),
			strconv.Itoa(s.Count),
			s.ProcessesString(),
			s.FirstSeen.Format("2006-01-02 15:04:05"),
			s.LastSeen.Format("2006-01-02 15:04:05"),
			s.LastDetail,
		}
		if err := w.Write(row); err != nil {
			return err
		}
	}
	w.Flush()
	return w.Error()
}
