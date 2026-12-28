//go:build linux

package sysops

import (
	"context"
	"testing"

	"caddy-gui/internal/config"
)

func TestMetricsLinuxLive(t *testing.T) {
	m := New(config.Config{}).Metrics(context.Background())
	if !m.Supported {
		t.Fatal("metrics should be supported on Linux")
	}
	if m.CPUCount <= 0 {
		t.Fatalf("cpu count = %d", m.CPUCount)
	}
	if m.UptimeSeconds <= 0 {
		t.Fatalf("uptime = %d", m.UptimeSeconds)
	}
	if m.MemTotalBytes == 0 {
		t.Fatal("memory total is zero")
	}
	if m.DiskTotalBytes == 0 {
		t.Fatal("disk total is zero")
	}
}
