//go:build !linux

package sysops

import "context"

func collectMetrics(_ context.Context, _ *Sys) SystemMetrics {
	return SystemMetrics{Supported: false}
}
