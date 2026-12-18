package gui

import (
	"testing"
	"unsafe"
)

func TestWin32StructSizesAMD64(t *testing.T) {
	checks := []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"WNDCLASSEXW", unsafe.Sizeof(wndClassExW{}), 80},
		{"POINT", unsafe.Sizeof(point{}), 8},
		{"MSG", unsafe.Sizeof(msg{}), 48},
		{"RECT", unsafe.Sizeof(rect{}), 16},
		{"LVCOLUMNW", unsafe.Sizeof(lvColumnW{}), 56},
		{"LVITEMW", unsafe.Sizeof(lvItemW{}), 88},
		{"NMHDR", unsafe.Sizeof(nmhdr{}), 24},
		{"NMITEMACTIVATE", unsafe.Sizeof(nmItemActivate{}), 72},
		{"INITCOMMONCONTROLSEX", unsafe.Sizeof(initCommonControlsEx{}), 8},
		{"LOGFONTW", unsafe.Sizeof(logFontW{}), 92},
		{"OPENFILENAMEW", unsafe.Sizeof(openFileNameW{}), 152},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s size = %d, want %d", c.name, c.got, c.want)
		}
	}
}

func TestShouldUpgradeDomain(t *testing.T) {
	if !shouldUpgradeDomain("", "PTR: host.example.com") {
		t.Error("empty should upgrade to PTR")
	}
	if !shouldUpgradeDomain("PTR: host.example.com", "api.example.com") {
		t.Error("PTR should upgrade to exact domain")
	}
	if shouldUpgradeDomain("api.example.com", "PTR: host.example.com") {
		t.Error("exact domain must not downgrade to PTR")
	}
	if shouldUpgradeDomain("api.example.com", "") {
		t.Error("must not downgrade to empty")
	}
}
