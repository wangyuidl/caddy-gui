// Package sysops wraps operating-system operations (systemctl, apt, xcaddy)
// behind a Runner interface so the apply/upgrade flows can be tested with a
// fake runner on any platform.
package sysops

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"sync"
)

// Runner executes external commands.
type Runner interface {
	// Run executes and returns combined output.
	Run(ctx context.Context, name string, args ...string) (string, error)
	// Stream executes, writing combined stdout+stderr to w as it arrives.
	Stream(ctx context.Context, w io.Writer, name string, args ...string) error
}

// ExecRunner is the real Runner backed by os/exec.
type ExecRunner struct{}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return buf.String(), err
}

// Stream implements Runner.
func (ExecRunner) Stream(ctx context.Context, w io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	lw := &lockedWriter{w: w}
	cmd.Stdout = lw
	cmd.Stderr = lw
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%s %v: %w", name, args, err)
	}
	return nil
}

// LookPath resolves name (which may be a bare name or a path).
func LookPath(name string) (string, bool) {
	p, err := exec.LookPath(name)
	return p, err == nil
}

// lineWriter buffers partial lines and forwards complete lines to a Logger.
type lineWriter struct {
	log func(string)
	buf []byte
}

func (l *lineWriter) Write(p []byte) (int, error) {
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		l.log(string(l.buf[:i]))
		l.buf = l.buf[i+1:]
	}
	return len(p), nil
}

// Flush emits any buffered partial line.
func (l *lineWriter) Flush() {
	if len(l.buf) > 0 {
		l.log(string(l.buf))
		l.buf = nil
	}
}
