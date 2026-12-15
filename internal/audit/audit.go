// Package audit appends one JSON line per firewall decision to a log file.
// Raw arguments are never written, since they may hold secrets: only the
// argument names and a SHA-256 of the canonical arguments, which is enough to
// match a log line to a call you have in hand.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Event is one log line.
type Event struct {
	Time     time.Time      `json:"ts"`
	Server   string         `json:"server"`
	Event    string         `json:"event"`
	Tool     string         `json:"tool,omitempty"`
	Decision string         `json:"decision,omitempty"`
	Reasons  []string       `json:"reasons,omitempty"`
	ArgKeys  []string       `json:"arg_keys,omitempty"`
	ArgsHash string         `json:"args_sha256,omitempty"`
	Details  map[string]any `json:"details,omitempty"`
}

// Logger writes events. A nil *Logger discards them.
type Logger struct {
	mu     sync.Mutex
	f      *os.File
	server string
	now    func() time.Time
}

// Open appends to file, creating it and its folder.
func Open(file, server string) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{f: f, server: server, now: time.Now}, nil
}

// Log writes one event.
func (l *Logger) Log(e Event) {
	if l == nil {
		return
	}
	e.Time = l.now().UTC()
	e.Server = l.server
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.f.Write(append(b, '\n'))
}

// Close closes the file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	return l.f.Close()
}

// Args summarises arguments for a log line: their top-level names and a hash.
func Args(args map[string]any) ([]string, string) {
	if args == nil {
		return nil, ""
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	b, _ := json.Marshal(args)
	sum := sha256.Sum256(b)
	return keys, hex.EncodeToString(sum[:])
}
