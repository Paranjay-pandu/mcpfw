// Package pin records a fingerprint of every tool definition a server shows,
// so a definition that changes later (a "rug pull") is caught and held back
// until a person approves it.
//
// Each server gets its own file, pins/<server>.json, so several firewall
// processes (one per server) never write the same file.
package pin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// Hash fingerprints the parts of a tool definition the agent reads.
func Hash(def map[string]any) string {
	sub := map[string]any{}
	for _, k := range []string{"name", "title", "description", "inputSchema", "outputSchema", "annotations"} {
		if v, ok := def[k]; ok {
			sub[k] = v
		}
	}
	b, _ := json.Marshal(sub) // map keys are sorted, so this is canonical
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Tool is what is recorded for one tool.
type Tool struct {
	Approved      string    `json:"approved,omitempty"` // hash the agent may see
	Pending       string    `json:"pending,omitempty"`  // newer hash waiting for approval
	PendingReason string    `json:"pending_reason,omitempty"`
	Description   string    `json:"description,omitempty"` // of the pending or approved definition, shortened
	Previous      string    `json:"previous_description,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
	Updated       time.Time `json:"updated"`
}

// Server is one server's file.
type Server struct {
	Server string           `json:"server"`
	Tools  map[string]*Tool `json:"tools"`
}

// Store is a folder of pin files.
type Store struct{ Dir string }

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

// ValidName reports whether a server name can be used as a file name.
func ValidName(name string) error {
	if !safeName.MatchString(name) {
		return fmt.Errorf("server name %q must be letters, digits, dot, dash or underscore", name)
	}
	return nil
}

func (s *Store) file(server string) string { return filepath.Join(s.Dir, "pins", server+".json") }

// Path returns the file for a server.
func (s *Store) Path(server string) string { return s.file(server) }

// Load reads a server's pins. A missing file gives an empty set.
func (s *Store) Load(server string) (*Server, error) {
	if err := ValidName(server); err != nil {
		return nil, err
	}
	p := &Server{Server: server, Tools: map[string]*Tool{}}
	b, err := os.ReadFile(s.file(server))
	if errors.Is(err, os.ErrNotExist) {
		return p, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, p); err != nil {
		return nil, fmt.Errorf("%s: %w", s.file(server), err)
	}
	if p.Tools == nil {
		p.Tools = map[string]*Tool{}
	}
	return p, nil
}

// Save writes a server's pins atomically.
func (s *Store) Save(p *Server) error {
	if err := ValidName(p.Server); err != nil {
		return err
	}
	dir := filepath.Dir(s.file(p.Server))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, p.Server+".*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), s.file(p.Server))
}

// ModTime returns the file's modification time, or zero.
func (s *Store) ModTime(server string) time.Time {
	fi, err := os.Stat(s.file(server))
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// Status of a tool after checking its pin.
type Status string

const (
	OK      Status = "ok"      // matches the approved definition
	New     Status = "new"     // first time seen; pinned now
	Changed Status = "changed" // differs from the approved definition; held back
	Held    Status = "held"    // never approved; held back (strict mode or a scan finding)
)

// Visible reports whether the agent may see and call the tool.
func (s Status) Visible() bool { return s == OK || s == New }

// Check compares a definition with its pin and updates the record.
// mode is "tofu" (trust and pin on first sight), "strict" (hold every new
// tool) or "off" (no pinning). suspicious holds a first-seen tool even in
// tofu mode, so a poisoned tool is never pinned automatically. It returns
// whether the record changed.
func (p *Server) Check(name, hash, description, mode string, suspicious bool, why string, now time.Time) (Status, bool) {
	if mode == "off" {
		if suspicious {
			return Held, false
		}
		return OK, false
	}
	t, ok := p.Tools[name]
	if !ok {
		t = &Tool{FirstSeen: now}
		p.Tools[name] = t
	}
	if t.Approved == hash {
		changed := t.Pending != ""
		t.Pending, t.PendingReason = "", ""
		if changed {
			t.Updated = now
		}
		return OK, changed
	}
	if t.Approved == "" {
		if mode == "tofu" && !suspicious {
			t.Approved = hash
			t.Description = short(description)
			t.Updated = now
			return New, true
		}
		reason := why
		if reason == "" {
			reason = "new tool; strict mode needs approval"
		}
		changed := t.Pending != hash || t.PendingReason != reason
		t.Pending, t.PendingReason = hash, reason
		t.Description = short(description)
		t.Updated = now
		return Held, changed || !ok
	}
	// Approved before, and different now.
	reason := "definition changed since it was approved"
	if why != "" {
		reason += "; " + why
	}
	changed := t.Pending != hash
	if changed {
		t.Previous = t.Description
		t.Description = short(description)
		t.Pending, t.PendingReason = hash, reason
		t.Updated = now
	}
	return Changed, changed
}

// Approve accepts the pending definition of a tool, or of every tool when name
// is "". It returns the names approved.
func (p *Server) Approve(name string, now time.Time) []string {
	var done []string
	for n, t := range p.Tools {
		if (name == "" || n == name) && t.Pending != "" {
			t.Approved = t.Pending
			t.Pending, t.PendingReason, t.Previous = "", "", ""
			t.Updated = now
			done = append(done, n)
		}
	}
	sort.Strings(done)
	return done
}

// Forget removes a tool's record, or every record when name is "".
func (p *Server) Forget(name string) int {
	if name == "" {
		n := len(p.Tools)
		p.Tools = map[string]*Tool{}
		return n
	}
	if _, ok := p.Tools[name]; ok {
		delete(p.Tools, name)
		return 1
	}
	return 0
}

func short(s string) string {
	r := []rune(s)
	if len(r) > 300 {
		return string(r[:300]) + "..."
	}
	return s
}
