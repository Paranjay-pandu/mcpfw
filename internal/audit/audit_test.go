package audit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogNeverHoldsArgs(t *testing.T) {
	f := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := Open(f, "demo")
	if err != nil {
		t.Fatal(err)
	}
	keys, sum := Args(map[string]any{"password": "hunter2", "b": 1})
	l.Log(Event{Event: "call", Tool: "login", ArgKeys: keys, ArgsHash: sum})
	l.Close()
	b, _ := os.ReadFile(f)
	if strings.Contains(string(b), "hunter2") || !strings.Contains(string(b), `"password"`) {
		t.Fatalf("log = %s", b)
	}
	if st, _ := os.Stat(f); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode().Perm())
	}
	var nl *Logger
	nl.Log(Event{}) // must not panic
}
