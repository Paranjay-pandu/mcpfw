// Package policy decides what happens to each tool call: allow, ask or deny.
//
// A config file holds defaults and per-server overrides:
//
//	{
//	  "defaults": { "packs": { "secrets": "deny", "shell": "ask" } },
//	  "servers": {
//	    "github": {
//	      "rules": [
//	        { "tool": "delete_*", "action": "deny" },
//	        { "tool": "create_*", "action": "ask" }
//	      ]
//	    }
//	  }
//	}
//
// Tool rules are checked in order and the first match wins; the server's rules
// come before the defaults' rules. Argument checks (packs and arg_rules) run
// after that and can only make the decision stricter.
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/Paranjay-pandu/mcpfw/internal/guard"
	"github.com/Paranjay-pandu/mcpfw/internal/scan"
)

// Action is what to do with a call.
type Action string

const (
	Allow Action = "allow"
	Ask   Action = "ask"
	Deny  Action = "deny"
)

func (a Action) rank() int {
	switch a {
	case Deny:
		return 3
	case Ask:
		return 2
	case Allow:
		return 1
	}
	return 0
}

func (a Action) valid() bool { return a.rank() > 0 }

// Stricter returns whichever of a and b is stricter.
func Stricter(a, b Action) Action {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

// ToolRule matches tool names with a glob (path.Match syntax).
type ToolRule struct {
	Tool   string `json:"tool"`
	Action Action `json:"action"`
	Reason string `json:"reason,omitempty"`
}

// ArgRule matches an argument value with a regular expression.
type ArgRule struct {
	Tool   string `json:"tool,omitempty"` // glob, default "*"
	Arg    string `json:"arg,omitempty"`  // argument name glob, default "*" (any string anywhere)
	Match  string `json:"match"`          // Go regular expression
	Action Action `json:"action"`
	Reason string `json:"reason,omitempty"`
	re     *regexp.Regexp
}

// Server is the policy for one server, or the defaults.
type Server struct {
	Default    Action            `json:"default,omitempty"`
	Rules      []ToolRule        `json:"rules,omitempty"`
	ArgRules   []ArgRule         `json:"arg_rules,omitempty"`
	Packs      map[string]Action `json:"packs,omitempty"`
	Roots      []string          `json:"roots,omitempty"`
	ShellArgs  []string          `json:"shell_args,omitempty"`
	Pin        string            `json:"pin,omitempty"`        // tofu, strict or off
	Quarantine string            `json:"quarantine,omitempty"` // scan severity that hides a tool: high, medium, low or off
	Redact     *bool             `json:"redact,omitempty"`
	AskTimeout int               `json:"ask_timeout_seconds,omitempty"`
}

// Config is the whole file.
type Config struct {
	Defaults Server            `json:"defaults"`
	Servers  map[string]Server `json:"servers"`
}

// Packs that exist.
var knownPacks = map[string]bool{"secrets": true, "shell": true, "roots": true}

// Builtin is used where neither the file's defaults nor the server set a value.
func Builtin() Server {
	t := true
	return Server{
		Default:    Allow,
		Packs:      map[string]Action{"secrets": Deny, "shell": Ask, "roots": Deny},
		Pin:        "tofu",
		Quarantine: "high",
		Redact:     &t,
		AskTimeout: 120,
	}
}

// Load reads a config file. A missing file gives an empty config, so the
// built-in defaults apply.
func Load(file string) (*Config, error) {
	c := &Config{Servers: map[string]Server{}}
	if file == "" {
		return c, nil
	}
	b, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if c.Servers == nil {
		c.Servers = map[string]Server{}
	}
	if err := c.Defaults.check("defaults"); err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	for name, s := range c.Servers {
		if err := s.check("servers." + name); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
	}
	return c, nil
}

func (s *Server) check(where string) error {
	if s.Default != "" && !s.Default.valid() {
		return fmt.Errorf("%s.default: %q is not allow, ask or deny", where, s.Default)
	}
	for i, r := range s.Rules {
		if !r.Action.valid() {
			return fmt.Errorf("%s.rules[%d].action: %q is not allow, ask or deny", where, i, r.Action)
		}
		if _, err := path.Match(r.Tool, ""); err != nil || r.Tool == "" {
			return fmt.Errorf("%s.rules[%d].tool: bad pattern %q", where, i, r.Tool)
		}
	}
	for i := range s.ArgRules {
		r := &s.ArgRules[i]
		if !r.Action.valid() {
			return fmt.Errorf("%s.arg_rules[%d].action: %q is not allow, ask or deny", where, i, r.Action)
		}
		re, err := regexp.Compile(r.Match)
		if err != nil || r.Match == "" {
			return fmt.Errorf("%s.arg_rules[%d].match: %v", where, i, err)
		}
		r.re = re
	}
	for name, a := range s.Packs {
		if !knownPacks[name] {
			return fmt.Errorf("%s.packs: unknown pack %q (have secrets, shell, roots)", where, name)
		}
		if !a.valid() && a != "off" {
			return fmt.Errorf("%s.packs.%s: %q is not allow, ask, deny or off", where, name, a)
		}
	}
	switch s.Pin {
	case "", "tofu", "strict", "off":
	default:
		return fmt.Errorf("%s.pin: %q is not tofu, strict or off", where, s.Pin)
	}
	if s.Quarantine != "" {
		if _, err := scan.ParseSeverity(s.Quarantine); err != nil {
			return fmt.Errorf("%s.quarantine: %v", where, err)
		}
	}
	return nil
}

// Effective is the merged policy for one server.
type Effective struct {
	Server
	Name       string
	quarantine scan.Severity
}

// For merges built-in defaults, the file's defaults and the server's own
// settings, in that order.
func (c *Config) For(name string) *Effective {
	b := Builtin()
	d := c.Defaults
	s := c.Servers[name]
	e := &Effective{Name: name}
	e.Default = pick(s.Default, d.Default, b.Default)
	e.Rules = append(append([]ToolRule{}, s.Rules...), d.Rules...)
	e.ArgRules = append(append([]ArgRule{}, s.ArgRules...), d.ArgRules...)
	e.Packs = map[string]Action{}
	for _, m := range []map[string]Action{b.Packs, d.Packs, s.Packs} {
		for k, v := range m {
			e.Packs[k] = v
		}
	}
	e.Roots = firstNonEmpty(s.Roots, d.Roots)
	e.ShellArgs = firstNonEmpty(s.ShellArgs, d.ShellArgs)
	e.Pin = pickS(s.Pin, d.Pin, b.Pin)
	e.Quarantine = pickS(s.Quarantine, d.Quarantine, b.Quarantine)
	e.quarantine, _ = scan.ParseSeverity(e.Quarantine)
	switch {
	case s.Redact != nil:
		e.Redact = s.Redact
	case d.Redact != nil:
		e.Redact = d.Redact
	default:
		e.Redact = b.Redact
	}
	e.AskTimeout = s.AskTimeout
	if e.AskTimeout == 0 {
		e.AskTimeout = d.AskTimeout
	}
	if e.AskTimeout == 0 {
		e.AskTimeout = b.AskTimeout
	}
	return e
}

func pick(a ...Action) Action {
	for _, x := range a {
		if x != "" {
			return x
		}
	}
	return Allow
}

func pickS(a ...string) string {
	for _, x := range a {
		if x != "" {
			return x
		}
	}
	return ""
}

func firstNonEmpty(a ...[]string) []string {
	for _, x := range a {
		if len(x) > 0 {
			return x
		}
	}
	return nil
}

// RedactOn reports whether results are redacted.
func (e *Effective) RedactOn() bool { return e.Redact == nil || *e.Redact }

// QuarantineAt returns the scan severity that hides a tool (0 means never).
func (e *Effective) QuarantineAt() scan.Severity { return e.quarantine }

// Decision is the outcome for one call.
type Decision struct {
	Action  Action   `json:"action"`
	Reasons []string `json:"reasons,omitempty"`
}

// ToolAction returns the action the tool rules alone give a tool, and the rule.
func (e *Effective) ToolAction(tool string) (Action, string) {
	for _, r := range e.Rules {
		if ok, _ := path.Match(r.Tool, tool); ok {
			why := r.Reason
			if why == "" {
				why = fmt.Sprintf("rule %q says %s", r.Tool, r.Action)
			}
			return r.Action, why
		}
	}
	return e.Default, fmt.Sprintf("default is %s", e.Default)
}

// Hidden reports whether a tool should be left out of the agent's tool list
// because the tool rules deny it outright.
func (e *Effective) Hidden(tool string) (bool, string) {
	a, why := e.ToolAction(tool)
	return a == Deny, why
}

// Evaluate decides one call.
func (e *Effective) Evaluate(tool string, args map[string]any) Decision {
	base, why := e.ToolAction(tool)
	d := Decision{Action: base}
	if base == Deny {
		d.Reasons = []string{why}
		return d
	}
	var reasons []string
	escalate := func(a Action, reason string) {
		if a == "off" || !a.valid() {
			return
		}
		if a.rank() > Allow.rank() {
			reasons = append(reasons, reason)
		}
		d.Action = Stricter(d.Action, a)
	}
	if a, ok := e.Packs["secrets"]; ok {
		for _, f := range guard.Secrets(args) {
			escalate(a, fmt.Sprintf("argument %s %s", f.Arg, f.Detail))
		}
	}
	if a, ok := e.Packs["roots"]; ok && len(e.Roots) > 0 {
		for _, f := range guard.Roots(args, e.Roots) {
			escalate(a, fmt.Sprintf("argument %s: %s", f.Arg, f.Detail))
		}
	}
	if a, ok := e.Packs["shell"]; ok {
		for _, f := range guard.Shell(args, e.ShellArgs) {
			escalate(a, fmt.Sprintf("argument %s %s", f.Arg, f.Detail))
		}
	}
	for _, r := range e.ArgRules {
		tg := r.Tool
		if tg == "" {
			tg = "*"
		}
		if ok, _ := path.Match(tg, tool); !ok {
			continue
		}
		ag := r.Arg
		if ag == "" {
			ag = "*"
		}
		for _, v := range guard.Strings(args) {
			if ok, _ := path.Match(ag, v.Key); !ok && ag != "*" {
				continue
			}
			if r.re.MatchString(v.S) {
				reason := r.Reason
				if reason == "" {
					reason = fmt.Sprintf("argument %s matches %q", v.Path, r.Match)
				}
				escalate(r.Action, reason)
				break
			}
		}
	}
	if base == Ask {
		reasons = append([]string{why}, reasons...)
	}
	d.Reasons = reasons
	return d
}
