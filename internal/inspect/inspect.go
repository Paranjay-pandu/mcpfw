// Package inspect connects to an MCP server as a client, reads what it offers
// and scans it, without letting any agent near it. It backs `mcpfw scan`.
package inspect

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/Paranjay-pandu/mcpfw/internal/pin"
	"github.com/Paranjay-pandu/mcpfw/internal/rpc"
	"github.com/Paranjay-pandu/mcpfw/internal/scan"
	"github.com/Paranjay-pandu/mcpfw/internal/tokens"
)

// ToolReport is one tool.
type ToolReport struct {
	Name     string         `json:"name"`
	Tokens   int            `json:"tokens_est"`
	Hash     string         `json:"sha256"`
	Max      string         `json:"max_severity"`
	Findings []scan.Finding `json:"findings,omitempty"`
}

// Report is the whole scan.
type Report struct {
	Server       string         `json:"server"`
	Version      string         `json:"version,omitempty"`
	Protocol     string         `json:"protocol,omitempty"`
	Instructions []scan.Finding `json:"instructions_findings,omitempty"`
	Tools        []ToolReport   `json:"tools"`
	TotalTokens  int            `json:"total_tokens_est"`
	High         int            `json:"tools_high"`
	Medium       int            `json:"tools_medium"`
}

// Run performs initialize and tools/list against a server and scans the result.
func Run(ctx context.Context, serverIn io.Writer, serverOut io.Reader) (*Report, error) {
	w := rpc.NewWriter(serverIn)
	r := rpc.NewReader(serverOut)
	msgs := make(chan rpc.Msg, 16)
	errc := make(chan error, 1)
	go func() {
		for {
			line, err := r.ReadLine()
			if err != nil {
				errc <- err
				return
			}
			m, err := rpc.Parse(line)
			if err != nil {
				continue // skip stray log lines
			}
			msgs <- m
		}
	}()
	var id int64
	call := func(method string, params map[string]any) (map[string]any, error) {
		id++
		if err := w.Write(rpc.Request(id, method, params)); err != nil {
			return nil, err
		}
		want := rpc.IDKey(id)
		for {
			select {
			case m := <-msgs:
				if m.IsRequest() {
					// Answer server requests (ping, roots, sampling) with an
					// error: the scanner offers no capabilities.
					w.Write(rpc.Error(m.ID(), -32601, "mcpfw scan does not support "+m.Method()))
					continue
				}
				if !m.IsResponse() || m.IDKey() != want {
					continue
				}
				if e, ok := m["error"]; ok {
					return nil, fmt.Errorf("%s failed: %v", method, e)
				}
				return m.Result(), nil
			case err := <-errc:
				if errors.Is(err, io.EOF) {
					return nil, errors.New("the server exited before answering " + method)
				}
				return nil, err
			case <-ctx.Done():
				return nil, fmt.Errorf("%s: %w", method, ctx.Err())
			}
		}
	}
	init, err := call("initialize", map[string]any{
		"protocolVersion": "2025-06-18",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "mcpfw-scan", "version": "0.1.0"},
	})
	if err != nil {
		return nil, err
	}
	rep := &Report{}
	if info, ok := init["serverInfo"].(map[string]any); ok {
		rep.Server, _ = info["name"].(string)
		rep.Version, _ = info["version"].(string)
	}
	rep.Protocol, _ = init["protocolVersion"].(string)
	if s, ok := init["instructions"].(string); ok {
		rep.Instructions = scan.Text("instructions", s)
	}
	w.Write(rpc.Notification("notifications/initialized", nil))
	cursor := ""
	for page := 0; page < 100; page++ {
		var params map[string]any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		res, err := call("tools/list", params)
		if err != nil {
			return nil, err
		}
		list, _ := res["tools"].([]any)
		for _, item := range list {
			def, ok := item.(map[string]any)
			if !ok {
				continue
			}
			name, _ := def["name"].(string)
			f := scan.Tool(def)
			tr := ToolReport{Name: name, Tokens: tokens.Estimate(def), Hash: pin.Hash(def), Findings: f}
			max := scan.Max(f)
			tr.Max = max.String()
			switch max {
			case scan.High:
				rep.High++
			case scan.Medium:
				rep.Medium++
			}
			rep.TotalTokens += tr.Tokens
			rep.Tools = append(rep.Tools, tr)
		}
		cursor, _ = res["nextCursor"].(string)
		if cursor == "" {
			break
		}
	}
	sort.SliceStable(rep.Tools, func(i, j int) bool { return rep.Tools[i].Tokens > rep.Tools[j].Tokens })
	return rep, nil
}

// Timeout is the default time allowed for a scan.
const Timeout = 30 * time.Second
