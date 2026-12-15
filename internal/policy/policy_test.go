package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, js string) *Config {
	t.Helper()
	f := filepath.Join(t.TempDir(), "c.json")
	os.WriteFile(f, []byte(js), 0o600)
	c, err := Load(f)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestBuiltinDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	e := c.For("x")
	if d := e.Evaluate("read", map[string]any{"path": "notes.txt"}); d.Action != Allow {
		t.Errorf("plain call: %+v", d)
	}
	if d := e.Evaluate("read", map[string]any{"path": "~/.ssh/id_rsa"}); d.Action != Deny {
		t.Errorf("secret path: %+v", d)
	}
	if d := e.Evaluate("shell", map[string]any{"command": "rm -rf /"}); d.Action != Ask {
		t.Errorf("shell: %+v", d)
	}
	if !e.RedactOn() || e.Pin != "tofu" {
		t.Errorf("defaults wrong: %+v", e)
	}
}

func TestRulesOrderAndEscalation(t *testing.T) {
	c := load(t, `{
	  "defaults": {"rules": [{"tool": "*", "action": "ask"}]},
	  "servers": {"fs": {
	    "rules": [{"tool": "delete_*", "action": "deny", "reason": "no deletes"}, {"tool": "read_*", "action": "allow"}],
	    "arg_rules": [{"tool": "read_*", "arg": "path", "match": "\\.pem$", "action": "deny"}],
	    "packs": {"shell": "off"},
	    "roots": ["/srv/project"]
	  }}
	}`)
	e := c.For("fs")
	if d := e.Evaluate("delete_file", nil); d.Action != Deny || d.Reasons[0] != "no deletes" {
		t.Errorf("delete: %+v", d)
	}
	if h, _ := e.Hidden("delete_file"); !h {
		t.Error("denied tool not hidden")
	}
	if d := e.Evaluate("read_file", map[string]any{"path": "/srv/project/a.txt"}); d.Action != Allow {
		t.Errorf("read inside root: %+v", d)
	}
	if d := e.Evaluate("read_file", map[string]any{"path": "/srv/project/cert.pem"}); d.Action != Deny {
		t.Errorf("arg rule: %+v", d)
	}
	if d := e.Evaluate("read_file", map[string]any{"path": "/etc/hosts"}); d.Action != Deny {
		t.Errorf("roots: %+v", d)
	}
	if d := e.Evaluate("write_file", map[string]any{"path": "/srv/project/a"}); d.Action != Ask {
		t.Errorf("defaults rule: %+v", d)
	}
	if d := e.Evaluate("run", map[string]any{"command": "rm -rf /"}); d.Action != Ask {
		t.Errorf("shell pack off should leave ask from defaults: %+v", d)
	}
	other := c.For("other")
	if len(other.Roots) != 0 {
		t.Errorf("roots leaked to another server")
	}
}

func TestArgRulesNeverLoosen(t *testing.T) {
	c := load(t, `{"servers":{"s":{"default":"deny","arg_rules":[{"match":".*","action":"allow"}]}}}`)
	if d := c.For("s").Evaluate("x", map[string]any{"a": "b"}); d.Action != Deny {
		t.Errorf("arg rule loosened a deny: %+v", d)
	}
}

func TestLoadRejectsBadConfig(t *testing.T) {
	bad := []string{
		`{"defaults":{"default":"maybe"}}`,
		`{"defaults":{"pin":"sometimes"}}`,
		`{"defaults":{"packs":{"nope":"deny"}}}`,
		`{"servers":{"s":{"arg_rules":[{"match":"(","action":"deny"}]}}}`,
		`{"servers":{"s":{"rules":[{"tool":"[","action":"deny"}]}}}`,
		`{"defaults":{"unknown_field":1}}`,
	}
	for _, js := range bad {
		f := filepath.Join(t.TempDir(), "c.json")
		os.WriteFile(f, []byte(js), 0o600)
		if _, err := Load(f); err == nil {
			t.Errorf("accepted %s", js)
		}
	}
}
