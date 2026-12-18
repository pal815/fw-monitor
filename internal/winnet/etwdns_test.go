package winnet

import (
	"testing"
	"unicode/utf16"
	"unsafe"
)

func TestETWStructSizesAMD64(t *testing.T) {
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"GUID", unsafe.Sizeof(etwGuid{}), 16},
		{"WNODE_HEADER", unsafe.Sizeof(wnodeHeader{}), 48},
		{"EVENT_TRACE_PROPERTIES", unsafe.Sizeof(eventTraceProperties{}), 120},
		{"EVENT_TRACE_HEADER", unsafe.Sizeof(eventTraceHeader{}), 48},
		{"EVENT_TRACE", unsafe.Sizeof(eventTrace{}), 88},
		{"SYSTEMTIME", unsafe.Sizeof(systemTime{}), 16},
		{"TIME_ZONE_INFORMATION", unsafe.Sizeof(timeZoneInformation{}), 172},
		{"TRACE_LOGFILE_HEADER", unsafe.Sizeof(traceLogfileHeader{}), 280},
		{"EVENT_TRACE_LOGFILEW", unsafe.Sizeof(eventTraceLogfileW{}), 448},
		{"EVENT_DESCRIPTOR", unsafe.Sizeof(eventDescriptor{}), 16},
		{"EVENT_HEADER", unsafe.Sizeof(eventHeader{}), 80},
		{"ETW_BUFFER_CONTEXT", unsafe.Sizeof(etwBufferContext{}), 4},
		{"EVENT_RECORD", unsafe.Sizeof(eventRecord{}), 112},
		{"PROPERTY_DATA_DESCRIPTOR", unsafe.Sizeof(propertyDataDescriptor{}), 16},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s size = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestParseDNSQueryResults(t *testing.T) {
	got := ParseDNSQueryResults("type: 5 cdn.example.com;type: 1 93.184.216.34;::ffff:1.2.3.4;127.0.0.1;2606:2800:220:1:248:1893:25c8:1946;")
	want := []string{"93.184.216.34", "1.2.3.4", "2606:2800:220:1:248:1893:25c8:1946"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestParseDNSClientUserData(t *testing.T) {
	encode := func(s string) []byte {
		u := utf16.Encode([]rune(s))
		u = append(u, 0)
		b := make([]byte, len(u)*2)
		for i, v := range u {
			b[i*2] = byte(v)
			b[i*2+1] = byte(v >> 8)
		}
		return b
	}

	var raw []byte
	raw = append(raw, encode("corp.api.example.com")...)
	raw = append(raw, make([]byte, 16)...)
	raw = append(raw, encode("type: 1 198.51.100.25;")...)

	qname, qres, ok := ParseDNSClientUserData(raw)
	if !ok {
		t.Fatal("ParseDNSClientUserData failed")
	}
	if qname != "corp.api.example.com" || qres != "type: 1 198.51.100.25;" {
		t.Fatalf("unexpected parse: qname=%q qres=%q", qname, qres)
	}
}
