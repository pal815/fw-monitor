package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fw-monitor/internal/model"
)

const (
	DefaultAddr    = "127.0.0.1:47891"
	maxPayloadSize = 64 * 1024
)

// BrowserEventPayload is sent by the browser companion extension when a request fails.
type BrowserEventPayload struct {
	URL       string `json:"url"`
	Host      string `json:"host"`
	Port      uint16 `json:"port"`
	IP        string `json:"ip"`
	Error     string `json:"error"`
	Initiator string `json:"initiator"`
	Type      string `json:"type"`
	Browser   string `json:"browser"`
}

// BrowserDNSMapping carries an IP-to-host association observed by the browser.
type BrowserDNSMapping struct {
	IP   string `json:"ip"`
	Host string `json:"host"`
}

// BrowserDNSBatch is a batched payload of browser DNS/IP mappings.
type BrowserDNSBatch struct {
	Mappings []BrowserDNSMapping `json:"mappings"`
}

// MapChromiumError maps Chromium net::ERR_* strings to FW-Monitor block reasons.
func MapChromiumError(errStr string) model.BlockReason {
	u := strings.ToUpper(errStr)
	switch {
	case strings.Contains(u, "TIMED_OUT"):
		return model.ReasonBrowserTimeout
	case strings.Contains(u, "CONNECTION_REFUSED"):
		return model.ReasonBrowserRefused
	case strings.Contains(u, "CONNECTION_RESET"),
		strings.Contains(u, "CONNECTION_CLOSED"),
		strings.Contains(u, "EMPTY_RESPONSE"):
		return model.ReasonBrowserReset
	case strings.Contains(u, "SSL_"),
		strings.Contains(u, "CERT_"):
		return model.ReasonBrowserTLS
	case strings.Contains(u, "NAME_NOT_RESOLVED"):
		return model.ReasonBrowserDNS
	case strings.Contains(u, "PROXY_"),
		strings.Contains(u, "TUNNEL_"):
		return model.ReasonBrowserProxy
	default:
		return model.ReasonBrowserBlocked
	}
}

func isAllowedOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	lower := strings.ToLower(strings.TrimSpace(origin))
	return strings.HasPrefix(lower, "chrome-extension://") ||
		strings.HasPrefix(lower, "extension://") ||
		strings.HasPrefix(lower, "moz-extension://")
}

// Server exposes a loopback-only HTTP bridge for the browser companion extension.
type Server struct {
	addr    string
	onEvent func(BrowserEventPayload, model.BlockReason)
	onDNS   func(ip string, host string)

	mu      sync.Mutex
	httpSrv *http.Server
	ln      net.Listener
	bound   string
	active  atomic.Bool
}

// NewServer creates a local loopback bridge Server bound to addr.
func NewServer(addr string, onEvent func(BrowserEventPayload, model.BlockReason), onDNS func(ip, host string)) *Server {
	if addr == "" {
		addr = DefaultAddr
	}
	return &Server{
		addr:    addr,
		onEvent: onEvent,
		onDNS:   onDNS,
	}
}

// Start binds the TCP listener synchronously and begins serving HTTP requests.
func (s *Server) Start() error {
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.withSecurity(s.handleHealth))
	mux.HandleFunc("/api/browser-dns", s.withSecurity(s.handleBrowserDNS))
	mux.HandleFunc("/api/browser-event", s.withSecurity(s.handleBrowserEvent))

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}

	s.mu.Lock()
	s.ln = ln
	s.bound = ln.Addr().String()
	s.httpSrv = srv
	s.mu.Unlock()
	s.active.Store(true)

	go func() {
		err := srv.Serve(ln)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.active.Store(false)
		}
	}()
	return nil
}

// Stop gracefully shuts down the loopback HTTP bridge.
func (s *Server) Stop() {
	s.active.Store(false)
	s.mu.Lock()
	srv := s.httpSrv
	s.httpSrv = nil
	s.ln = nil
	s.mu.Unlock()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_ = srv.Shutdown(ctx)
		cancel()
	}
}

// Addr returns the bound listener address (useful when started on ":0" in tests).
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound != "" {
		return s.bound
	}
	return s.addr
}

// Active reports whether the loopback bridge is currently listening.
func (s *Server) Active() bool {
	return s.active.Load()
}

func (s *Server) withSecurity(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if !isAllowedOrigin(origin) {
			http.Error(w, "forbidden origin", http.StatusForbidden)
			return
		}
		if origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true,"version":"0.3.0"}`))
}

func (s *Server) handleBrowserDNS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var batch BrowserDNSBatch
	if err := json.NewDecoder(io.LimitReader(r.Body, maxPayloadSize)).Decode(&batch); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if s.onDNS != nil {
		for _, m := range batch.Mappings {
			ip := net.ParseIP(strings.TrimSpace(m.IP))
			host := strings.TrimSuffix(strings.TrimSpace(m.Host), ".")
			if ip == nil || host == "" {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				ip = ip4
			}
			if model.IsAlwaysIgnoredIP(ip) {
				continue
			}
			s.onDNS(ip.String(), host)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (s *Server) handleBrowserEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var payload BrowserEventPayload
	if err := json.NewDecoder(io.LimitReader(r.Body, maxPayloadSize)).Decode(&payload); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if payload.URL == "" && payload.Host == "" {
		http.Error(w, "missing url/host", http.StatusBadRequest)
		return
	}
	reason := MapChromiumError(payload.Error)
	if s.onEvent != nil {
		s.onEvent(payload, reason)
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}
