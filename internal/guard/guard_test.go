package guard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSecrets(t *testing.T) {
	cases := map[string]bool{
		"~/.ssh/id_rsa":                     true,
		"/home/bob/.aws/credentials":        true,
		"%2Fhome%2Fbob%2F.ssh%2Fid_ed25519": true,
		"cat .env":                          true,
		"README.md":                         false,
		"src/environment.go":                false,
	}
	for s, want := range cases {
		got := len(Secrets(map[string]any{"path": s})) > 0
		if got != want {
			t.Errorf("Secrets(%q) = %v, want %v", s, got, want)
		}
	}
	nested := map[string]any{"opts": map[string]any{"files": []any{"a.txt", "~/.kube/config"}}}
	f := Secrets(nested)
	if len(f) != 1 || f[0].Arg != "opts.files[1]" {
		t.Fatalf("nested = %+v", f)
	}
}

func TestRoots(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "sub"), 0o755)
	outside := t.TempDir()
	link := filepath.Join(root, "escape")
	if err := os.Symlink(outside, link); err != nil {
		t.Skip("no symlinks")
	}
	roots := []string{root}
	in := []string{filepath.Join(root, "sub", "file.txt"), filepath.Join(root, "new", "deeper.txt")}
	out := []string{"/etc/passwd", filepath.Join(root, "..", "x"), filepath.Join(link, "secret.txt"), "../../etc/hosts"}
	for _, p := range in {
		if f := Roots(map[string]any{"path": p}, roots); len(f) > 0 {
			t.Errorf("flagged inside path %s: %v", p, f)
		}
	}
	for _, p := range out {
		if f := Roots(map[string]any{"path": p}, roots); len(f) == 0 {
			t.Errorf("allowed outside path %s", p)
		}
	}
	if f := Roots(map[string]any{"query": "hello world"}, roots); len(f) > 0 {
		t.Errorf("flagged plain text: %v", f)
	}
}

func TestShellOnlyNamedArgs(t *testing.T) {
	if f := Shell(map[string]any{"command": "rm -rf /"}, DefaultShellArgs); len(f) == 0 {
		t.Error("command arg not checked")
	}
	if f := Shell(map[string]any{"note": "rm -rf /"}, DefaultShellArgs); len(f) > 0 {
		t.Error("checked a non-shell argument")
	}
	if f := Shell(map[string]any{"Command": "rm -rf /"}, DefaultShellArgs); len(f) == 0 {
		t.Error("case variant of command not checked")
	}
}
