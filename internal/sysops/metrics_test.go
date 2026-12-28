package sysops

import (
	"math"
	"strings"
	"testing"
)

func almostEqual(a, b float64) bool {
	return math.Abs(a-b) < 1e-9
}

func TestParseUptimeAndLoadAvg(t *testing.T) {
	if got := parseUptimeSeconds("12345.67 999.00\n"); !almostEqual(got, 12345.67) {
		t.Fatalf("uptime = %v", got)
	}
	if got := parseUptimeSeconds("garbage"); got != 0 {
		t.Fatalf("invalid uptime = %v, want 0", got)
	}
	l1, l5, l15 := parseLoadAvg("0.15 0.10 0.05 1/234 5678\n")
	if !almostEqual(l1, 0.15) || !almostEqual(l5, 0.10) || !almostEqual(l15, 0.05) {
		t.Fatalf("load = %v %v %v", l1, l5, l15)
	}
	if a, b, c := parseLoadAvg("x"); a != 0 || b != 0 || c != 0 {
		t.Fatalf("invalid load = %v %v %v", a, b, c)
	}
}

func TestParseMeminfo(t *testing.T) {
	content := strings.Join([]string{
		"MemTotal:        1000 kB",
		"MemFree:          100 kB",
		"MemAvailable:     400 kB",
		"Buffers:           50 kB",
		"Cached:           250 kB",
		"SwapTotal:        200 kB",
		"SwapFree:         150 kB",
		"",
	}, "\n")
	mi := parseMeminfo(content)
	if mi.TotalBytes != 1000*1024 || mi.AvailableBytes != 400*1024 || mi.SwapTotalBytes != 200*1024 || mi.SwapFreeBytes != 150*1024 {
		t.Fatalf("unexpected meminfo: %+v", mi)
	}

	// Older kernels without MemAvailable fall back to MemFree+Buffers+Cached.
	fallback := "MemTotal: 1000 kB\nMemFree: 100 kB\nBuffers: 50 kB\nCached: 250 kB\n"
	if got := parseMeminfo(fallback).AvailableBytes; got != 400*1024 {
		t.Fatalf("fallback available = %d", got)
	}
}

func TestParseCPULineAndPercent(t *testing.T) {
	total, idle, ok := parseCPULine("cpu  100 0 50 800 50 0 0 0 0 0")
	if !ok || total != 1000 || idle != 850 {
		t.Fatalf("parseCPU = (%d, %d, %v), want (1000, 850, true)", total, idle, ok)
	}
	if _, _, ok := parseCPULine("intr 123"); ok {
		t.Fatal("non-cpu line should not parse")
	}
	if got := cpuUsagePercent(1000, 850, 1100, 900); got != 50 {
		t.Fatalf("cpu usage = %v, want 50", got)
	}
	if got := cpuUsagePercent(1000, 850, 1000, 850); got != 0 {
		t.Fatalf("unchanged cpu usage = %v, want 0", got)
	}
	if got := cpuUsagePercent(1000, 850, 1100, 1200); got != 0 {
		t.Fatalf("clamped idle usage = %v, want 0", got)
	}
}

func TestParseProcStatHelpers(t *testing.T) {
	rest := make([]string, 25)
	for i := range rest {
		rest[i] = "0"
	}
	rest[0] = "S"
	rest[19] = "98765"
	stat := "1234 (caddy) " + strings.Join(rest, " ")
	ticks, ok := parseProcStatStartTicks(stat)
	if !ok || ticks != 98765 {
		t.Fatalf("start ticks = (%d, %v), want (98765, true)", ticks, ok)
	}

	// comm may itself contain spaces and parentheses.
	weird := "1234 (ca)ddy worker) " + strings.Join(rest, " ")
	if ticks, ok := parseProcStatStartTicks(weird); !ok || ticks != 98765 {
		t.Fatalf("weird comm start ticks = (%d, %v)", ticks, ok)
	}
	if _, ok := parseProcStatStartTicks("not a stat line"); ok {
		t.Fatal("invalid stat should not parse")
	}

	if got := parseProcStatmRSS("1000 250 100 0 0 0 0\n", 4096); got != 250*4096 {
		t.Fatalf("rss = %d, want %d", got, 250*4096)
	}
	if got := parseProcStatmRSS("bad", 4096); got != 0 {
		t.Fatalf("invalid rss = %d, want 0", got)
	}
}

func TestPercentRatio(t *testing.T) {
	if got := percentRatio(1, 3); got != 33.3 {
		t.Fatalf("percent = %v, want 33.3", got)
	}
	if got := percentRatio(5, 0); got != 0 {
		t.Fatalf("zero total percent = %v", got)
	}
	if got := percentRatio(10, 5); got != 100 {
		t.Fatalf("clamped percent = %v", got)
	}
}
