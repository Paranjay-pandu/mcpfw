package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTextPatterns(t *testing.T) {
	secrets := []string{
		"AKIAZ7FAKEDEMOKEY123",
		"ghp_" + strings.Repeat("a1B2", 9),
		"xoxb-123456789012-123456789012-" + strings.Repeat("a", 24),
		"sk_live_" + strings.Repeat("9z", 12),
		"sk-ant-api03-" + strings.Repeat("Ab3", 30),
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"postgres://admin:S3cretPass99@db.example.com/app",
		"Authorization: Bearer abcdef1234567890abcdef",
		"aws_secret_access_key = tR8vQ2mN5xL0pK7jH3gF9dS1aZ6wE4yU",
		"-----BEGIN RSA PRIVATE KEY-----\nMIIEow\n-----END RSA PRIVATE KEY-----",
	}
	for _, s := range secrets {
		res := Result{}
		out := Text("value: "+s, res)
		if res.Total() == 0 || !strings.Contains(out, Mask) {
			t.Errorf("not redacted: %q -> %q", s, out)
		}
	}
}

func TestTextLeavesCodeAlone(t *testing.T) {
	keep := []string{
		`password = request.form["password"]`,
		`token = os.environ.get("TOKEN")`,
		`secret = "changeme"`,
		`api_key = ${API_KEY}`,
		"The password field must be 8 characters.",
		"commit 3f2a9c1d",
	}
	for _, s := range keep {
		res := Result{}
		if out := Text(s, res); out != s {
			t.Errorf("changed %q -> %q", s, out)
		}
	}
}

func TestValueByKey(t *testing.T) {
	var v any
	json.Unmarshal([]byte(`{"user":"bob","password":"hunter2","token_count":42,"nested":[{"name":"API_KEY","value":"abc"}],"pair":["password","p4ss"],"image":{"type":"image","data":"QUJD"}}`), &v)
	res := Result{}
	out := Value(v, res).(map[string]any)
	if out["password"] != Mask || out["user"] != "bob" {
		t.Fatalf("key redaction: %v", out)
	}
	if out["token_count"] != float64(42) {
		t.Errorf("number changed: %v", out["token_count"])
	}
	if out["nested"].([]any)[0].(map[string]any)["value"] != Mask {
		t.Errorf("name/value pair not masked: %v", out["nested"])
	}
	if out["pair"].([]any)[1] != Mask {
		t.Errorf("[key, value] pair not masked: %v", out["pair"])
	}
	if out["image"].(map[string]any)["data"] != "QUJD" {
		t.Errorf("image data touched")
	}
}

func TestSensitiveKey(t *testing.T) {
	for k, want := range map[string]bool{"Password": true, "client-secret": true, "GITHUB_TOKEN": true, "username": false, "path": false} {
		if SensitiveKey(k) != want {
			t.Errorf("SensitiveKey(%q) != %v", k, want)
		}
	}
}
