package sysops

import (
	"context"
	"math"
	"strconv"
	"strings"
)

// SystemMetrics is the host and Caddy process snapshot shown on the dashboard.
// CPU/RAM/disk/uptime fields are only populated on Linux (Supported == true).
type SystemMetrics struct {
	Supported         bool                `json:"supported"`
	Hostname          string              `json:"hostname,omitempty"`
	Kernel            string              `json:"kernel,omitempty"`
	UptimeSeconds     int64               `json:"uptime_seconds,omitempty"`
	CPUCount          int                 `json:"cpu_count"`
	CPUUsagePercent   float64             `json:"cpu_usage_percent"`
	Load1             float64             `json:"load1"`
	Load5             float64             `json:"load5"`
	Load15            float64             `json:"load15"`
	MemTotalBytes     uint64              `json:"mem_total_bytes"`
	MemAvailableBytes uint64              `json:"mem_available_bytes"`
	MemUsedBytes      uint64              `json:"mem_used_bytes"`
	MemUsedPercent    float64             `json:"mem_used_percent"`
	SwapTotalBytes    uint64              `json:"swap_total_bytes"`
	SwapUsedBytes     uint64              `json:"swap_used_bytes"`
	DiskPath          string              `json:"disk_path,omitempty"`
	DiskTotalBytes    uint64              `json:"disk_total_bytes"`
	DiskUsedBytes     uint64              `json:"disk_used_bytes"`
	DiskFreeBytes     uint64              `json:"disk_free_bytes"`
	DiskUsedPercent   float64             `json:"disk_used_percent"`
	CaddyProcess      CaddyProcessMetrics `json:"caddy_process"`
}

// CaddyProcessMetrics describes the running Caddy main process.
type CaddyProcessMetrics struct {
	Running       bool   `json:"running"`
	PID           int    `json:"pid,omitempty"`
	MemoryBytes   uint64 `json:"memory_bytes,omitempty"`
	UptimeSeconds int64  `json:"uptime_seconds,omitempty"`
}

// Metrics gathers runtime host/Caddy metrics. Supported platforms populate
// the snapshot; other platforms return Supported == false.
func (s *Sys) Metrics(ctx context.Context) SystemMetrics {
	return collectMetrics(ctx, s)
}

type memInfo struct {
	TotalBytes     uint64
	AvailableBytes uint64
	SwapTotalBytes uint64
	SwapFreeBytes  uint64
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func percentRatio(part, total uint64) float64 {
	if total == 0 {
		return 0
	}
	p := float64(part) / float64(total) * 100
	if p < 0 {
		p = 0
	}
	if p > 100 {
		p = 100
	}
	return round1(p)
}

func parseUptimeSeconds(content string) float64 {
	fields := strings.Fields(content)
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func parseLoadAvg(content string) (float64, float64, float64) {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return 0, 0, 0
	}
	vals := [3]float64{}
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseFloat(fields[i], 64)
		if err != nil || v < 0 {
			return 0, 0, 0
		}
		vals[i] = v
	}
	return vals[0], vals[1], vals[2]
}

func parseMeminfo(content string) memInfo {
	vals := map[string]uint64{}
	for _, line := range strings.Split(content, "\n") {
		key, rest, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		vals[strings.TrimSpace(key)] = kb * 1024
	}
	mi := memInfo{
		TotalBytes:     vals["MemTotal"],
		AvailableBytes: vals["MemAvailable"],
		SwapTotalBytes: vals["SwapTotal"],
		SwapFreeBytes:  vals["SwapFree"],
	}
	if mi.AvailableBytes == 0 && mi.TotalBytes > 0 {
		mi.AvailableBytes = vals["MemFree"] + vals["Buffers"] + vals["Cached"]
	}
	return mi
}

// parseCPULine parses the aggregate "cpu" line from /proc/stat. guest and
// guest_nice are excluded because they are already included in user/nice.
func parseCPULine(line string) (total, idle uint64, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 5 || fields[0] != "cpu" {
		return 0, 0, false
	}
	end := len(fields)
	if end > 9 {
		end = 9
	}
	for i := 1; i < end; i++ {
		v, err := strconv.ParseUint(fields[i], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		total += v
	}
	idleVal, _ := strconv.ParseUint(fields[4], 10, 64)
	iowaitVal := uint64(0)
	if len(fields) > 5 {
		iowaitVal, _ = strconv.ParseUint(fields[5], 10, 64)
	}
	return total, idleVal + iowaitVal, true
}

func cpuUsagePercent(prevTotal, prevIdle, curTotal, curIdle uint64) float64 {
	if curTotal <= prevTotal {
		return 0
	}
	totalDelta := curTotal - prevTotal
	var idleDelta uint64
	if curIdle >= prevIdle {
		idleDelta = curIdle - prevIdle
	}
	if idleDelta > totalDelta {
		idleDelta = totalDelta
	}
	return round1(float64(totalDelta-idleDelta) / float64(totalDelta) * 100)
}

// parseProcStatStartTicks extracts field 22 (starttime, in clock ticks) from a
// /proc/<pid>/stat line. It starts after the final ')' because comm may contain
// spaces or parentheses.
func parseProcStatStartTicks(stat string) (uint64, bool) {
	end := strings.LastIndex(stat, ")")
	if end < 0 {
		return 0, false
	}
	fields := strings.Fields(stat[end+1:])
	// fields[0] is field 3 (state), so field 22 is index 19.
	if len(fields) <= 19 {
		return 0, false
	}
	ticks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, false
	}
	return ticks, true
}

func parseProcStatmRSS(content string, pageSize int) uint64 {
	fields := strings.Fields(content)
	if len(fields) < 2 || pageSize <= 0 {
		return 0
	}
	pages, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil {
		return 0
	}
	return pages * uint64(pageSize)
}
