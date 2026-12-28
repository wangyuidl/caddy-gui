//go:build linux

package sysops

import (
	"context"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func collectMetrics(ctx context.Context, s *Sys) SystemMetrics {
	m := SystemMetrics{Supported: true}
	m.Hostname, _ = os.Hostname()
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		m.Kernel = strings.TrimSpace(string(b))
	}
	m.CPUCount = runtime.NumCPU()

	var hostUptime float64
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		hostUptime = parseUptimeSeconds(string(b))
		m.UptimeSeconds = int64(hostUptime)
	}
	if b, err := os.ReadFile("/proc/loadavg"); err == nil {
		m.Load1, m.Load5, m.Load15 = parseLoadAvg(string(b))
	}
	m.CPUUsagePercent = sampleCPUUsage(ctx)

	if b, err := os.ReadFile("/proc/meminfo"); err == nil {
		mi := parseMeminfo(string(b))
		m.MemTotalBytes = mi.TotalBytes
		m.MemAvailableBytes = mi.AvailableBytes
		if mi.TotalBytes >= mi.AvailableBytes {
			m.MemUsedBytes = mi.TotalBytes - mi.AvailableBytes
		}
		m.MemUsedPercent = percentRatio(m.MemUsedBytes, mi.TotalBytes)
		m.SwapTotalBytes = mi.SwapTotalBytes
		if mi.SwapTotalBytes >= mi.SwapFreeBytes {
			m.SwapUsedBytes = mi.SwapTotalBytes - mi.SwapFreeBytes
		}
	}

	if used, total, free, pct, ok := diskUsage("/"); ok {
		m.DiskPath = "/"
		m.DiskTotalBytes = total
		m.DiskUsedBytes = used
		m.DiskFreeBytes = free
		m.DiskUsedPercent = pct
	}

	m.CaddyProcess = collectCaddyProcess(ctx, s, hostUptime)
	return m
}

func readCPUStat() (total, idle uint64, ok bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	line, _, _ := strings.Cut(string(b), "\n")
	return parseCPULine(line)
}

func sampleCPUUsage(ctx context.Context) float64 {
	prevTotal, prevIdle, ok := readCPUStat()
	if !ok {
		return 0
	}
	timer := time.NewTimer(120 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return 0
	case <-timer.C:
	}
	curTotal, curIdle, ok := readCPUStat()
	if !ok {
		return 0
	}
	return cpuUsagePercent(prevTotal, prevIdle, curTotal, curIdle)
}

func diskUsage(path string) (used, total, free uint64, pct float64, ok bool) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, 0, 0, 0, false
	}
	bsize := uint64(st.Bsize)
	if bsize == 0 {
		return 0, 0, 0, 0, false
	}
	total = st.Blocks * bsize
	if st.Bfree <= st.Blocks {
		used = (st.Blocks - st.Bfree) * bsize
	}
	free = st.Bavail * bsize
	if total == 0 {
		return 0, 0, 0, 0, false
	}
	return used, total, free, percentRatio(used, total), true
}

func collectCaddyProcess(ctx context.Context, s *Sys, hostUptime float64) CaddyProcessMetrics {
	pid := caddyMainPID(ctx, s)
	if pid <= 0 {
		return CaddyProcessMetrics{}
	}
	pm := CaddyProcessMetrics{Running: true, PID: pid}
	procDir := filepath.Join("/proc", strconv.Itoa(pid))
	if b, err := os.ReadFile(filepath.Join(procDir, "statm")); err == nil {
		pm.MemoryBytes = parseProcStatmRSS(string(b), os.Getpagesize())
	}
	if b, err := os.ReadFile(filepath.Join(procDir, "stat")); err == nil {
		if ticks, ok := parseProcStatStartTicks(string(b)); ok && hostUptime > 0 {
			// USER_HZ exposed by procfs is 100 on Linux.
			startedAt := float64(ticks) / 100
			if hostUptime > startedAt {
				pm.UptimeSeconds = int64(math.Round(hostUptime - startedAt))
			}
		}
	}
	return pm
}

func caddyMainPID(ctx context.Context, s *Sys) int {
	if s != nil && s.Runner != nil {
		if _, ok := LookPath("systemctl"); ok {
			if out, err := s.Runner.Run(ctx, "systemctl", "show", "-p", "MainPID", "--value", "caddy"); err == nil {
				if pid, err := strconv.Atoi(strings.TrimSpace(out)); err == nil && pid > 0 {
					return pid
				}
			}
		}
	}
	return findProcByName("caddy")
}

func findProcByName(name string) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err == nil && strings.TrimSpace(string(b)) == name {
			return pid
		}
	}
	return 0
}
