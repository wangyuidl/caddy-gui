//go:build !windows

package sysops

import "os"

func isRoot() bool { return os.Geteuid() == 0 }
