package logger

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"testing"
	"time"

	"fw-monitor/internal/model"
)

func TestAutoCSVLoggerAndExport(t *testing.T) {
	dir := t.TempDir()
	l, err := NewAutoCSVLogger(dir)
	if err != nil {
		t.Fatalf("NewAutoCSVLogger failed: %v", err)
	}
	now := time.Date(2026, 12, 17, 15, 30, 0, 0, time.Local)
	ev := model.BlockEvent{
		Timestamp:   now,
		Reason:      model.ReasonSynDrop,
		Protocol:    "TCP",
		LocalIP:     "10.0.0.5",
		LocalPort:   50000,
		DstIP:       "93.184.216.34",
		DstPort:     443,
		Domain:      "api.example.com",
		ProcessName: "curl.exe",
		PID:         4242,
		ProcessPath: `C:\Windows\System32\curl.exe`,
		SynRetries:  2,
		Source:      "raw_socket",
		Detail:      "TCP SYN 응답 없음 (2회 시도, 4.0s 경과)",
	}
	if err := l.Write(ev); err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	raw, err := os.ReadFile(l.Path())
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !bytes.HasPrefix(raw, utf8BOM) {
		t.Fatal("missing UTF-8 BOM in AutoCSVLogger file")
	}
	r := csv.NewReader(bytes.NewReader(raw[len(utf8BOM):]))
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatalf("csv.ReadAll failed: %v", err)
	}
	if len(recs) != 2 {
		t.Fatalf("expected 2 CSV rows, got %d", len(recs))
	}
	if recs[0][0] != "시각" || recs[1][5] != "93.184.216.34" || recs[1][7] != "api.example.com" {
		t.Fatalf("unexpected CSV content: %+v", recs)
	}

	// Summary export test
	sumPath := filepath.Join(dir, "summary.csv")
	summaries := []model.SummaryEntry{
		{
			DstIP:      "93.184.216.34",
			DstPort:    443,
			Protocol:   "TCP",
			Domain:     "api.example.com",
			Reason:     model.ReasonSynDrop,
			Count:      3,
			Processes:  map[string]struct{}{"curl.exe": {}, "chrome.exe": {}},
			FirstSeen:  now,
			LastSeen:   now.Add(10 * time.Second),
			LastDetail: "테스트 상세",
		},
	}
	if err := ExportSummaryCSV(sumPath, summaries); err != nil {
		t.Fatalf("ExportSummaryCSV failed: %v", err)
	}
	sumRaw, err := os.ReadFile(sumPath)
	if err != nil {
		t.Fatalf("ReadFile summary failed: %v", err)
	}
	if !bytes.HasPrefix(sumRaw, utf8BOM) {
		t.Fatal("missing UTF-8 BOM in summary CSV")
	}
	sr := csv.NewReader(bytes.NewReader(sumRaw[len(utf8BOM):]))
	srecs, err := sr.ReadAll()
	if err != nil {
		t.Fatalf("summary csv.ReadAll failed: %v", err)
	}
	if len(srecs) != 2 || srecs[1][6] != "chrome.exe, curl.exe" {
		t.Fatalf("unexpected summary CSV rows: %+v", srecs)
	}
}
