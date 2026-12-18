package bridge

import (
	"bytes"
	"net/http"
	"testing"

	"fw-monitor/internal/model"
)

func TestMapChromiumError(t *testing.T) {
	cases := []struct {
		err  string
		want model.BlockReason
	}{
		{"net::ERR_CONNECTION_TIMED_OUT", model.ReasonBrowserTimeout},
		{"net::ERR_CONNECTION_REFUSED", model.ReasonBrowserRefused},
		{"net::ERR_CONNECTION_RESET", model.ReasonBrowserReset},
		{"net::ERR_SSL_PROTOCOL_ERROR", model.ReasonBrowserTLS},
		{"net::ERR_NAME_NOT_RESOLVED", model.ReasonBrowserDNS},
		{"net::ERR_PROXY_CONNECTION_FAILED", model.ReasonBrowserProxy},
		{"net::ERR_BLOCKED_BY_ADMINISTRATOR", model.ReasonBrowserBlocked},
	}
	for _, tc := range cases {
		if got := MapChromiumError(tc.err); got != tc.want {
			t.Errorf("MapChromiumError(%q) = %s, want %s", tc.err, got, tc.want)
		}
	}
}

func TestBridgeServerEndpointsAndSecurity(t *testing.T) {
	var gotEvents []BrowserEventPayload
	var gotReasons []model.BlockReason
	var gotDNS []string

	srv := NewServer(
		"127.0.0.1:0",
		func(p BrowserEventPayload, r model.BlockReason) {
			gotEvents = append(gotEvents, p)
			gotReasons = append(gotReasons, r)
		},
		func(ip, host string) {
			gotDNS = append(gotDNS, ip+"="+host)
		},
	)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()

	base := "http://" + srv.Addr()

	// 1. Health check
	resp, err := http.Get(base + "/api/health")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/health failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// 2. Web origin must be rejected with 403
	reqBad, _ := http.NewRequest(http.MethodPost, base+"/api/browser-event", bytes.NewBufferString(`{"url":"https://a.com"}`))
	reqBad.Header.Set("Origin", "https://evil.example.com")
	respBad, err := http.DefaultClient.Do(reqBad)
	if err != nil || respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for web origin, got %v err=%v", respBad, err)
	}
	_ = respBad.Body.Close()

	// 3. Extension origin allowed for /api/browser-dns
	reqDNS, _ := http.NewRequest(http.MethodPost, base+"/api/browser-dns", bytes.NewBufferString(`{"mappings":[{"ip":"211.233.209.28","host":"sub.samsung.com"},{"ip":"127.0.0.1","host":"localhost"}]}`))
	reqDNS.Header.Set("Origin", "extension://abcdef123456")
	respDNS, err := http.DefaultClient.Do(reqDNS)
	if err != nil || respDNS.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/browser-dns failed: resp=%v err=%v", respDNS, err)
	}
	_ = respDNS.Body.Close()
	if len(gotDNS) != 1 || gotDNS[0] != "211.233.209.28=sub.samsung.com" {
		t.Fatalf("unexpected DNS mappings: %v", gotDNS)
	}

	// 4. Extension origin allowed for /api/browser-event
	reqEv, _ := http.NewRequest(http.MethodPost, base+"/api/browser-event", bytes.NewBufferString(`{"url":"https://blocked.example.com/app.js","host":"blocked.example.com","port":443,"ip":"211.233.209.28","error":"net::ERR_CONNECTION_TIMED_OUT","browser":"msedge.exe"}`))
	reqEv.Header.Set("Origin", "chrome-extension://abcdef123456")
	respEv, err := http.DefaultClient.Do(reqEv)
	if err != nil || respEv.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/browser-event failed: resp=%v err=%v", respEv, err)
	}
	_ = respEv.Body.Close()
	if len(gotEvents) != 1 || gotReasons[0] != model.ReasonBrowserTimeout || gotEvents[0].Browser != "msedge.exe" {
		t.Fatalf("unexpected browser event: events=%+v reasons=%+v", gotEvents, gotReasons)
	}
}
