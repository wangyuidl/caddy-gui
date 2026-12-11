// Package jobs runs long operations (install/upgrade/build) in the
// background, persists their logs, and broadcasts log lines to subscribers.
package jobs

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"caddy-gui/internal/store"
)

// Logger receives one line (with trailing newline) at a time.
type Logger func(line string)

// Manager owns running jobs.
type Manager struct {
	store   *store.Store
	mu      sync.Mutex
	subs    map[int64]map[chan string]struct{}
	running map[string]bool // job type -> running
}

func NewManager(s *store.Store) *Manager {
	return &Manager{store: s, subs: map[int64]map[chan string]struct{}{}, running: map[string]bool{}}
}

// ErrAlreadyRunning is returned when a job of the same type is in flight.
var ErrAlreadyRunning = fmt.Errorf("a job of this type is already running")

// Start launches fn in a goroutine as a tracked job. fn receives a Logger
// that persists + broadcasts each line.
func (m *Manager) Start(typ string, fn func(ctx context.Context, log Logger) error) (int64, error) {
	m.mu.Lock()
	if m.running[typ] {
		m.mu.Unlock()
		return 0, ErrAlreadyRunning
	}
	rec, err := m.store.CreateJob(typ)
	if err != nil {
		m.mu.Unlock()
		return 0, err
	}
	m.running[typ] = true
	m.subs[rec.ID] = map[chan string]struct{}{}
	m.mu.Unlock()

	go func() {
		defer func() {
			m.mu.Lock()
			delete(m.running, typ)
			for ch := range m.subs[rec.ID] {
				close(ch)
				delete(m.subs[rec.ID], ch)
			}
			delete(m.subs, rec.ID)
			m.mu.Unlock()
		}()

		log := func(line string) {
			if !strings.HasSuffix(line, "\n") {
				line += "\n"
			}
			_ = m.store.AppendJobLog(rec.ID, line)
			m.mu.Lock()
			for ch := range m.subs[rec.ID] {
				select {
				case ch <- line:
				default: // slow consumer: drop, they can refetch full log
				}
			}
			m.mu.Unlock()
		}

		err := fn(context.Background(), log)
		if err != nil {
			log("[caddy-gui] FAILED: " + err.Error())
			_ = m.store.FinishJob(rec.ID, "failed", err.Error())
		} else {
			log("[caddy-gui] done")
			_ = m.store.FinishJob(rec.ID, "success", "")
		}
	}()
	return rec.ID, nil
}

// Subscribe registers a live log listener. Caller must call cancel when done.
// Returns the full log so far (for replay) and a channel of new lines.
func (m *Manager) Subscribe(id int64) (string, <-chan string, func(), error) {
	rec, err := m.store.GetJob(id)
	if err != nil {
		return "", nil, nil, err
	}
	ch := make(chan string, 64)
	if rec.Status != "running" {
		close(ch)
		return rec.Log, ch, func() {}, nil
	}
	m.mu.Lock()
	if _, ok := m.subs[id]; !ok {
		m.subs[id] = map[chan string]struct{}{}
	}
	m.subs[id][ch] = struct{}{}
	m.mu.Unlock()
	cancel := func() {
		m.mu.Lock()
		delete(m.subs[id], ch)
		m.mu.Unlock()
	}
	return rec.Log, ch, cancel, nil
}
