// Package proxy sits between an MCP client (the agent) and one MCP server over
// stdio, and applies the firewall to the traffic:
//
//   - tools/list responses: each tool is scanned and checked against its pin;
//     changed, suspicious and denied tools are left out of what the agent sees.
//   - tools/call requests: the call is checked against the tool list and the
//     policy, and is forwarded, refused, or put to the person through MCP
//     elicitation.
//   - results (tools/call, resources/read, prompts/get, tasks/result, log
//     messages): secrets are redacted.
//   - initialize responses: poisoned server instructions are removed.
//
// The proxy fails closed: a message it cannot parse is dropped, a call to a
// tool it has not seen listed is refused, and an approval with no answer is a
// no.
package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Paranjay-pandu/mcpfw/internal/audit"
	"github.com/Paranjay-pandu/mcpfw/internal/pin"
	"github.com/Paranjay-pandu/mcpfw/internal/policy"
	"github.com/Paranjay-pandu/mcpfw/internal/redact"
	"github.com/Paranjay-pandu/mcpfw/internal/rpc"
	"github.com/Paranjay-pandu/mcpfw/internal/scan"
	"github.com/Paranjay-pandu/mcpfw/internal/tokens"
)

// Options configure a Proxy.
type Options struct {
	Name   string            // server name, used for pins, policy and logs
	Policy *policy.Effective // merged policy for this server
	Pins   *pin.Store
	Audit  *audit.Logger // may be nil
	Log    io.Writer     // human-readable notices (stderr); may be nil
	Now    func() time.Time
	// Watch is how often the pins file is checked for approvals made with
	// `mcpfw approve`. Zero means two seconds; negative turns it off.
	Watch time.Duration
}

// Proxy is one client-to-server connection.
type Proxy struct {
	opt      Options
	toClient *rpc.Writer
	toServer *rpc.Writer

	mu           sync.Mutex
	pending      map[string]call // client requests whose responses need work
	tools        map[string]toolState
	listed       bool
	clientElicit bool
	waiters      map[string]chan rpc.Msg
	noticed      map[string]bool
	pinsMod      time.Time

	listMu sync.Mutex
	seq    atomic.Uint64
	done   chan struct{}
	wg     sync.WaitGroup
}

type call struct {
	method string
	tool   string
}

type toolState struct {
	visible bool
	reason  string
}

// New makes a proxy.
func New(opt Options) *Proxy {
	if opt.Now == nil {
		opt.Now = time.Now
	}
	return &Proxy{
		opt:     opt,
		pending: map[string]call{},
		tools:   map[string]toolState{},
		waiters: map[string]chan rpc.Msg{},
		noticed: map[string]bool{},
		done:    make(chan struct{}),
	}
}

// Run moves messages until the server's output ends. Closing clientIn closes
// serverIn, which asks the server to exit.
func (p *Proxy) Run(ctx context.Context, clientIn io.Reader, clientOut io.Writer, serverIn io.WriteCloser, serverOut io.Reader) error {
	p.toClient = rpc.NewWriter(clientOut)
	p.toServer = rpc.NewWriter(serverIn)
	p.pinsMod = p.opt.Pins.ModTime(p.opt.Name)

	serverDone := make(chan error, 1)
	go func() { serverDone <- p.serverLoop(serverOut) }()
	go func() {
		err := p.clientLoop(clientIn)
		if err != nil {
			p.notice("reading from the client: %v", err)
		}
		serverIn.Close()
	}()
	if p.opt.Watch >= 0 {
		go p.watch()
	}
	var err error
	select {
	case err = <-serverDone:
	case <-ctx.Done():
		err = ctx.Err()
	}
	close(p.done)
	p.wg.Wait()
	return err
}

func (p *Proxy) clientLoop(in io.Reader) error {
	r := rpc.NewReader(in)
	for {
		line, err := r.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, rpc.ErrTooLong) {
			p.notice("dropped a message from the client over the 64 MiB limit")
			continue
		}
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		m, err := rpc.Parse(line)
		if err != nil {
			if errors.Is(err, rpc.ErrBatch) {
				p.toClient.Write(rpc.Error(nil, -32600, "mcpfw: JSON-RPC batches are not supported; send one message per line"))
			} else {
				p.notice("dropped a message from the client that is not valid JSON-RPC (%v)", err)
			}
			continue
		}
		p.fromClient(m)
	}
}

func (p *Proxy) serverLoop(out io.Reader) error {
	r := rpc.NewReader(out)
	for {
		line, err := r.ReadLine()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if errors.Is(err, rpc.ErrTooLong) {
			p.notice("dropped a message from the server over the 64 MiB limit")
			continue
		}
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(line))) == 0 {
			continue
		}
		m, err := rpc.Parse(line)
		if err != nil {
			// Servers sometimes print logs to stdout. Never pass those on:
			// they bypass every check, redaction included.
			p.notice("dropped server output that is not JSON-RPC: %q", clip(string(line), 100))
			continue
		}
		p.fromServer(m)
	}
}

func (p *Proxy) fromClient(m rpc.Msg) {
	switch {
	case m.IsResponse():
		if rpc.InternalID(m.ID()) {
			p.deliver(m)
			return
		}
		p.toServer.Write(m)
	case m.IsRequest():
		if rpc.InternalID(m.ID()) {
			p.toClient.Write(rpc.Error(m.ID(), -32600, "mcpfw: request ids starting with \"mcpfw-\" are reserved"))
			return
		}
		switch m.Method() {
		case "initialize":
			if caps, ok := m.Params()["capabilities"].(map[string]any); ok {
				if _, ok := caps["elicitation"]; ok {
					p.mu.Lock()
					p.clientElicit = true
					p.mu.Unlock()
				}
			}
			p.track(m, call{method: "initialize"})
			p.toServer.Write(m)
		case "tools/list":
			p.track(m, call{method: "tools/list"})
			p.toServer.Write(m)
		case "tools/call":
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				p.handleCall(m)
			}()
		case "resources/read", "prompts/get", "tasks/result":
			p.track(m, call{method: m.Method()})
			p.toServer.Write(m)
		default:
			p.toServer.Write(m)
		}
	case m.IsNotification():
		p.toServer.Write(m)
		if m.Method() == "notifications/initialized" {
			p.wg.Add(1)
			go func() {
				defer p.wg.Done()
				if err := p.ensureTools(false); err != nil {
					p.notice("could not read the server's tool list: %v", err)
				}
			}()
		}
	default:
		p.notice("dropped a message from the client that is neither a request, a response nor a notification")
	}
}

func (p *Proxy) fromServer(m rpc.Msg) {
	switch {
	case m.IsResponse():
		if rpc.InternalID(m.ID()) {
			// Check the proxy's own tool lists here, in the order the server
			// answered, so a slow, older list can never undo a newer one.
			p.mu.Lock()
			c, ok := p.pending[m.IDKey()]
			delete(p.pending, m.IDKey())
			p.mu.Unlock()
			if ok && c.method == "tools/list" {
				if res := m.Result(); res != nil {
					p.filterList(res)
				}
			}
			p.deliver(m)
			return
		}
		p.mu.Lock()
		c, ok := p.pending[m.IDKey()]
		delete(p.pending, m.IDKey())
		p.mu.Unlock()
		if ok {
			switch c.method {
			case "initialize":
				p.filterInit(m)
			case "tools/list":
				if res := m.Result(); res != nil {
					p.filterList(res)
				}
			default: // tools/call, resources/read, prompts/get, tasks/result
				p.redactResult(m, c)
			}
		}
		p.toClient.Write(m)
	case m.IsRequest():
		if rpc.InternalID(m.ID()) {
			p.toServer.Write(rpc.Error(m.ID(), -32600, "mcpfw: request ids starting with \"mcpfw-\" are reserved"))
			return
		}
		p.toClient.Write(m)
	case m.IsNotification():
		if m.Method() == "notifications/message" && p.opt.Policy.RedactOn() {
			if params := m.Params(); params != nil {
				res := redact.Result{}
				redact.Value(params, res)
				if res.Total() > 0 {
					p.audit(audit.Event{Event: "secrets_redacted", Details: map[string]any{"in": "log message", "counts": map[string]int(res)}})
				}
			}
		}
		p.toClient.Write(m)
	default:
		p.notice("dropped a message from the server that is neither a request, a response nor a notification")
	}
}

func (p *Proxy) track(m rpc.Msg, c call) {
	p.mu.Lock()
	p.pending[m.IDKey()] = c
	p.mu.Unlock()
}

// handleCall decides a tools/call request.
func (p *Proxy) handleCall(m rpc.Msg) {
	params := m.Params()
	name, _ := params["name"].(string)
	if name == "" {
		p.toClient.Write(rpc.Error(m.ID(), -32602, "mcpfw: tools/call needs a tool name"))
		return
	}
	var args map[string]any
	if raw, ok := params["arguments"]; ok && raw != nil {
		a, isObj := raw.(map[string]any)
		if !isObj {
			p.block(m, name, nil, []string{"arguments must be a JSON object"})
			return
		}
		args = a
	}
	if err := p.ensureTools(false); err != nil {
		p.block(m, name, args, []string{"the server's tool list could not be read: " + err.Error()})
		return
	}
	p.mu.Lock()
	st, known := p.tools[name]
	p.mu.Unlock()
	if !known {
		p.block(m, name, args, []string{"the server did not list a tool with this name"})
		return
	}
	if !st.visible {
		p.block(m, name, args, []string{st.reason})
		return
	}
	d := p.opt.Policy.Evaluate(name, args)
	switch d.Action {
	case policy.Deny:
		p.block(m, name, args, d.Reasons)
		return
	case policy.Ask:
		ok, why := p.ask(name, args, d.Reasons)
		if !ok {
			p.block(m, name, args, append(d.Reasons, why))
			return
		}
		d.Reasons = append(d.Reasons, why)
	}
	keys, hash := audit.Args(args)
	p.audit(audit.Event{Event: "call", Tool: name, Decision: string(d.Action), Reasons: d.Reasons, ArgKeys: keys, ArgsHash: hash})
	p.track(m, call{method: "tools/call", tool: name})
	p.toServer.Write(m)
}

func (p *Proxy) block(m rpc.Msg, tool string, args map[string]any, reasons []string) {
	keys, hash := audit.Args(args)
	p.audit(audit.Event{Event: "call", Tool: tool, Decision: "blocked", Reasons: reasons, ArgKeys: keys, ArgsHash: hash})
	text := fmt.Sprintf("mcpfw blocked this call to %q on server %q.\nReason: %s\nTell the user what was blocked and why; do not try to get around it.",
		tool, p.opt.Name, strings.Join(reasons, "; "))
	p.notice("blocked %s: %s", tool, strings.Join(reasons, "; "))
	p.toClient.Write(rpc.Result(m.ID(), map[string]any{
		"content": []any{map[string]any{"type": "text", "text": text}},
		"isError": true,
	}))
}

// ask puts a call to the person through MCP elicitation.
func (p *Proxy) ask(tool string, args map[string]any, reasons []string) (bool, string) {
	p.mu.Lock()
	can := p.clientElicit
	p.mu.Unlock()
	if !can {
		return false, "it needs a person's approval and this client cannot show approval prompts (MCP elicitation); add an allow rule for it to the mcpfw config to let it through"
	}
	shown := map[string]any{}
	for k, v := range args {
		shown[k] = v
	}
	redact.Value(shown, redact.Result{})
	argText, _ := json.MarshalIndent(shown, "", "  ")
	msg := fmt.Sprintf("mcpfw: the agent wants to run %q on server %q.\n\nWhy this needs your approval:\n- %s\n\nArguments:\n%s",
		tool, p.opt.Name, strings.Join(reasons, "\n- "), clip(string(argText), 1500))
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"approve": map[string]any{"type": "boolean", "title": "Allow this one call", "default": false},
		},
		"required": []any{"approve"},
	}
	timeout := time.Duration(p.opt.Policy.AskTimeout) * time.Second
	resp, err := p.request(p.toClient, "elicitation/create", map[string]any{"message": msg, "requestedSchema": schema}, timeout)
	if err != nil {
		return false, "no approval was given (" + err.Error() + ")"
	}
	if e, ok := resp["error"]; ok {
		return false, fmt.Sprintf("the approval prompt failed (%v)", e)
	}
	res := resp.Result()
	action, _ := res["action"].(string)
	content, _ := res["content"].(map[string]any)
	if action == "accept" && content["approve"] == true {
		return true, "approved by the user"
	}
	if action == "accept" {
		return false, "the user did not tick approve"
	}
	switch action {
	case "decline":
		return false, "the user declined"
	case "cancel":
		return false, "the user dismissed the approval prompt"
	}
	return false, "the approval prompt gave no answer"
}

// request sends a request of the proxy's own and waits for the answer.
func (p *Proxy) request(w *rpc.Writer, method string, params map[string]any, timeout time.Duration) (rpc.Msg, error) {
	id := rpc.NewInternalID(p.seq.Add(1))
	ch := make(chan rpc.Msg, 1)
	key := rpc.IDKey(id)
	p.mu.Lock()
	p.waiters[key] = ch
	if method == "tools/list" {
		p.pending[key] = call{method: method}
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.waiters, key)
		delete(p.pending, key)
		p.mu.Unlock()
	}()
	if err := w.Write(rpc.Request(id, method, params)); err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	select {
	case m := <-ch:
		return m, nil
	case <-time.After(timeout):
		return nil, fmt.Errorf("timed out after %s", timeout)
	case <-p.done:
		return nil, errors.New("connection closed")
	}
}

func (p *Proxy) deliver(m rpc.Msg) {
	p.mu.Lock()
	ch, ok := p.waiters[m.IDKey()]
	p.mu.Unlock()
	if ok {
		select {
		case ch <- m:
		default:
		}
	}
}

// ensureTools makes sure the tool list has been read and checked. With force,
// it reads it again.
func (p *Proxy) ensureTools(force bool) error {
	p.listMu.Lock()
	defer p.listMu.Unlock()
	p.mu.Lock()
	listed := p.listed
	p.mu.Unlock()
	if listed && !force {
		return nil
	}
	cursor := ""
	for page := 0; page < 100; page++ {
		var params map[string]any
		if cursor != "" {
			params = map[string]any{"cursor": cursor}
		}
		resp, err := p.request(p.toServer, "tools/list", params, 30*time.Second)
		if err != nil {
			return err
		}
		if e, ok := resp["error"]; ok {
			return fmt.Errorf("server answered with an error: %v", e)
		}
		res := resp.Result()
		if res == nil {
			return errors.New("server sent no result")
		}
		// fromServer has already checked this page with filterList.
		next, _ := res["nextCursor"].(string)
		if next == "" {
			return nil
		}
		cursor = next
	}
	return errors.New("tool list has more than 100 pages")
}

// filterList checks each tool in a tools/list result and keeps only those the
// agent may see. It edits res in place.
func (p *Proxy) filterList(res map[string]any) {
	list, _ := res["tools"].([]any)
	now := p.opt.Now()
	pol := p.opt.Policy
	pins, err := p.opt.Pins.Load(p.opt.Name)
	if err != nil {
		p.notice("could not read pins, so every tool is held back: %v", err)
		res["tools"] = []any{}
		return
	}
	visible := []any{}
	changed := false
	shownTok, hiddenTok, hiddenN := 0, 0, 0
	states := map[string]toolState{}
	for _, item := range list {
		def, ok := item.(map[string]any)
		if !ok {
			continue
		}
		name, _ := def["name"].(string)
		if name == "" {
			continue
		}
		findings := scan.Tool(def)
		sev := scan.Max(findings)
		q := pol.QuarantineAt()
		suspicious := q > 0 && sev >= q
		why := ""
		if suspicious {
			why = "scan found " + summarise(findings, q)
		}
		desc, _ := def["description"].(string)
		hash := pin.Hash(def)
		status, ch := pins.Check(name, hash, desc, pol.Pin, suspicious, why, now)
		changed = changed || ch
		est := tokens.Estimate(def)
		st := toolState{visible: true}
		switch {
		case status == pin.Changed:
			st = toolState{reason: fmt.Sprintf("its definition changed since it was approved, which can be a rug pull; check it, then run: mcpfw approve %s %s", p.opt.Name, name)}
			p.once("changed:"+name+":"+hash, func() {
				p.audit(audit.Event{Event: "tool_changed", Tool: name, Details: map[string]any{"hash": hash, "findings": findings}})
				p.notice("tool %q changed since it was approved and is held back. Review it with `mcpfw pins %s`, then `mcpfw approve %s %s`.", name, p.opt.Name, p.opt.Name, name)
			})
		case status == pin.Held:
			reason := why
			if t := pins.Tools[name]; t != nil && t.PendingReason != "" {
				reason = t.PendingReason
			}
			st = toolState{reason: fmt.Sprintf("it is held for review (%s); check it, then run: mcpfw approve %s %s", reason, p.opt.Name, name)}
			p.once("held:"+name+":"+hash, func() {
				p.audit(audit.Event{Event: "tool_held", Tool: name, Details: map[string]any{"hash": hash, "reason": reason, "findings": findings}})
				p.notice("tool %q is held for review: %s", name, reason)
			})
		default:
			if hidden, hwhy := pol.Hidden(name); hidden {
				st = toolState{reason: "the policy denies it (" + hwhy + ")"}
				p.once("hidden:"+name, func() {
					p.audit(audit.Event{Event: "tool_hidden", Tool: name, Reasons: []string{hwhy}})
				})
			} else {
				if status == pin.New {
					p.audit(audit.Event{Event: "tool_pinned", Tool: name, Details: map[string]any{"hash": hash}})
				}
				if sev >= scan.Medium {
					p.once("warn:"+name+":"+hash, func() {
						p.audit(audit.Event{Event: "tool_warning", Tool: name, Details: map[string]any{"findings": findings}})
						p.notice("tool %q has scan findings below the hold level: %s", name, summarise(findings, scan.Medium))
					})
				}
			}
		}
		states[name] = st
		if st.visible {
			visible = append(visible, def)
			shownTok += est
		} else {
			hiddenTok += est
			hiddenN++
		}
	}
	p.mu.Lock()
	if changed {
		// Save under the lock, so the watcher never mistakes the proxy's own
		// write for an approval made with `mcpfw approve`.
		if err := p.opt.Pins.Save(pins); err != nil {
			p.notice("could not save pins: %v", err)
		}
		p.pinsMod = p.opt.Pins.ModTime(p.opt.Name)
	}
	for k, v := range states {
		p.tools[k] = v
	}
	p.listed = true
	p.mu.Unlock()
	res["tools"] = visible
	p.audit(audit.Event{Event: "tools_listed", Details: map[string]any{
		"shown": len(visible), "held_or_hidden": hiddenN, "shown_tokens_est": shownTok, "hidden_tokens_est": hiddenTok,
	}})
}

// filterInit removes poisoned server instructions and declares listChanged,
// which the proxy sends when an approval changes the tool list.
func (p *Proxy) filterInit(m rpc.Msg) {
	res := m.Result()
	if res == nil {
		return
	}
	if s, ok := res["instructions"].(string); ok && s != "" {
		f := scan.Text("instructions", s)
		q := p.opt.Policy.QuarantineAt()
		if sev := scan.Max(f); q > 0 && sev >= q {
			delete(res, "instructions")
			p.audit(audit.Event{Event: "instructions_removed", Details: map[string]any{"findings": f}})
			p.notice("removed the server's instructions: scan found %s", summarise(f, q))
		} else if sev >= scan.Medium {
			p.audit(audit.Event{Event: "instructions_warning", Details: map[string]any{"findings": f}})
		}
	}
	if caps, ok := res["capabilities"].(map[string]any); ok {
		if t, ok := caps["tools"].(map[string]any); ok {
			t["listChanged"] = true
		}
	}
}

func (p *Proxy) redactResult(m rpc.Msg, c call) {
	if !p.opt.Policy.RedactOn() {
		return
	}
	res := m.Result()
	if res == nil {
		return
	}
	counts := redact.Result{}
	redact.Value(res, counts)
	if counts.Total() > 0 {
		p.audit(audit.Event{Event: "secrets_redacted", Tool: c.tool, Details: map[string]any{"in": c.method, "counts": map[string]int(counts)}})
		what := c.method
		if c.tool != "" {
			what = c.tool
		}
		p.notice("redacted %d secret(s) from the result of %s", counts.Total(), what)
	}
}

// watch notices approvals made with `mcpfw approve` while the proxy runs,
// re-reads the tool list and tells the client to reload it.
func (p *Proxy) watch() {
	every := p.opt.Watch
	if every == 0 {
		every = 2 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-p.done:
			return
		case <-t.C:
		}
		mt := p.opt.Pins.ModTime(p.opt.Name)
		p.mu.Lock()
		fresh := p.listed && mt.After(p.pinsMod)
		if fresh {
			p.pinsMod = mt
		}
		p.mu.Unlock()
		if !fresh {
			continue
		}
		if err := p.ensureTools(true); err != nil {
			p.notice("pins changed but the tool list could not be re-read: %v", err)
			continue
		}
		p.toClient.Write(rpc.Notification("notifications/tools/list_changed", nil))
		p.notice("pins changed; asked the client to reload its tool list")
	}
}

func (p *Proxy) once(key string, fn func()) {
	p.mu.Lock()
	seen := p.noticed[key]
	p.noticed[key] = true
	p.mu.Unlock()
	if !seen {
		fn()
	}
}

func (p *Proxy) audit(e audit.Event) {
	if p.opt.Audit != nil {
		p.opt.Audit.Log(e)
	}
}

func (p *Proxy) notice(format string, a ...any) {
	if p.opt.Log == nil {
		return
	}
	fmt.Fprintf(p.opt.Log, "mcpfw[%s]: %s\n", p.opt.Name, fmt.Sprintf(format, a...))
}

// summarise lists the rules of findings at or above min.
func summarise(fs []scan.Finding, min scan.Severity) string {
	var parts []string
	seen := map[string]bool{}
	for _, f := range fs {
		if f.Severity < min {
			continue
		}
		k := f.Rule + " in " + f.Where
		if !seen[k] {
			seen[k] = true
			parts = append(parts, fmt.Sprintf("%s (%s) in %s", f.Rule, f.Level, f.Where))
		}
	}
	sort.Strings(parts)
	if len(parts) > 3 {
		parts = append(parts[:3], fmt.Sprintf("and %d more", len(parts)-3))
	}
	return strings.Join(parts, ", ")
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}
