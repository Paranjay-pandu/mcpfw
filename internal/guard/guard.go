// Package guard checks the arguments of a tool call before the call reaches the
// server. Each check is a "pack" that a policy can switch on and give an action
// (allow, ask or deny):
//
//   - secrets: an argument points at a secret file (SSH keys, cloud credentials,
//     .env files and so on).
//   - roots: a path argument lies outside the folders the policy allows.
//   - shell: a command argument runs something destructive (rm, dd, mkfs,
//     shutdown, a pipe into a shell, a force push and so on).
//
// The shell pack is a tripwire for the common cases, not a sandbox: a
// determined server or a creative command can get past any list like this.
// Pair it with "ask" so a person sees anything it flags, and run untrusted
// servers in a container.
package guard

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"

	"github.com/Paranjay-pandu/mcpfw/internal/scan"
)

// Finding is one problem with an argument.
type Finding struct {
	Pack   string `json:"pack"`
	Arg    string `json:"arg"`
	Detail string `json:"detail"`
}

// Value is one string found in the arguments, with where it was.
type Value struct {
	Path string // e.g. "options.files[2]"
	Key  string // the nearest object key, e.g. "files"
	S    string
}

// Strings returns every string value in args, in a stable order.
func Strings(args map[string]any) []Value {
	var out []Value
	var walk func(v any, path, key string, depth int)
	walk = func(v any, path, key string, depth int) {
		if depth > 32 {
			return
		}
		switch x := v.(type) {
		case string:
			out = append(out, Value{Path: path, Key: key, S: x})
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if path != "" {
					p = path + "." + k
				}
				walk(x[k], p, k, depth+1)
			}
		case []any:
			for i, e := range x {
				walk(e, fmt.Sprintf("%s[%d]", path, i), key, depth+1)
			}
		}
	}
	walk(args, "", "", 0)
	return out
}

var sensitive = regexp.MustCompile(scan.SensitivePathPattern)

// Secrets flags arguments that point at secret files.
func Secrets(args map[string]any) []Finding {
	var out []Finding
	for _, v := range Strings(args) {
		for _, s := range variants(v.S) {
			if m := sensitive.FindString(s); m != "" {
				out = append(out, Finding{Pack: "secrets", Arg: v.Path, Detail: fmt.Sprintf("refers to a secret file or credential (%q)", strings.TrimSpace(m))})
				break
			}
		}
	}
	return out
}

// variants returns s plus decoded forms an attacker might use to dodge a match.
func variants(s string) []string {
	out := []string{s}
	if strings.Contains(s, "%") {
		if u, err := url.PathUnescape(s); err == nil && u != s {
			out = append(out, u)
		}
	}
	if strings.Contains(s, "/./") || strings.Contains(s, "//") || strings.Contains(s, "\\") {
		out = append(out, filepath.ToSlash(filepath.Clean(strings.ReplaceAll(s, "\\", "/"))))
	}
	return out
}

var pathKey = regexp.MustCompile(`(?i)(path|file|dir|folder|root|cwd|source|src|dest|destination|target|location|uri)`)

// Roots flags path arguments that resolve outside every allowed root. A path
// argument is one whose name looks like a path or whose value looks like an
// absolute path. Relative paths are allowed unless they climb with "..".
func Roots(args map[string]any, roots []string) []Finding {
	if len(roots) == 0 {
		return nil
	}
	var resolved []string
	for _, r := range roots {
		if p, err := absolute(r); err == nil {
			resolved = append(resolved, realpath(p))
		}
	}
	var out []Finding
	for _, v := range Strings(args) {
		s := strings.TrimSpace(v.S)
		if s == "" {
			continue
		}
		abs := looksAbsolute(s)
		if !abs && !pathKey.MatchString(v.Key) {
			continue
		}
		if !abs {
			if hasDotDot(s) {
				out = append(out, Finding{Pack: "roots", Arg: v.Path, Detail: "relative path climbs out with \"..\""})
			}
			continue
		}
		p, err := absolute(s)
		if err != nil {
			out = append(out, Finding{Pack: "roots", Arg: v.Path, Detail: "path could not be read: " + err.Error()})
			continue
		}
		p = realpath(p)
		if !inside(p, resolved) {
			out = append(out, Finding{Pack: "roots", Arg: v.Path, Detail: fmt.Sprintf("path %q is outside the allowed folders", p)})
		}
	}
	return out
}

func looksAbsolute(s string) bool {
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~/") || s == "~" || strings.HasPrefix(strings.ToLower(s), "file:") || strings.HasPrefix(s, `\\`) {
		return true
	}
	return len(s) >= 3 && s[1] == ':' && (s[2] == '\\' || s[2] == '/') && isLetter(s[0])
}

func isLetter(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }

func hasDotDot(s string) bool {
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if part == ".." {
			return true
		}
	}
	return false
}

// absolute expands ~ and file:// and returns a cleaned absolute path.
func absolute(s string) (string, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(strings.ToLower(s), "file:") {
		u, err := url.Parse(s)
		if err != nil {
			return "", err
		}
		s = u.Path
		if runtime.GOOS == "windows" && len(s) > 2 && s[0] == '/' && s[2] == ':' {
			s = s[1:]
		}
	}
	if s == "~" || strings.HasPrefix(s, "~/") || strings.HasPrefix(s, `~\`) {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		s = filepath.Join(home, s[1:])
	}
	if strings.Contains(s, "%") {
		if u, err := url.PathUnescape(s); err == nil {
			s = u
		}
	}
	return filepath.Abs(filepath.Clean(s))
}

// realpath resolves symlinks in the longest prefix of p that exists, so a link
// inside an allowed folder that points elsewhere is judged by its target.
func realpath(p string) string {
	rest := ""
	cur := p
	for {
		if r, err := filepath.EvalSymlinks(cur); err == nil {
			if rest == "" {
				return r
			}
			return filepath.Join(r, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

func inside(p string, roots []string) bool {
	for _, r := range roots {
		rel, err := filepath.Rel(r, p)
		if err != nil {
			continue
		}
		if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
			if runtime.GOOS == "windows" && !strings.EqualFold(filepath.VolumeName(r), filepath.VolumeName(p)) {
				continue
			}
			return true
		}
	}
	return false
}

// DefaultShellArgs names the arguments the shell pack reads as commands.
var DefaultShellArgs = []string{"command", "cmd", "commands", "script", "shell", "bash", "sh", "powershell", "pwsh", "commandline", "command_line", "run", "exec", "code"}

// Shell flags destructive commands in command-like arguments. names lists the
// argument names (case-insensitive) to treat as commands.
func Shell(args map[string]any, names []string) []Finding {
	if len(names) == 0 {
		names = DefaultShellArgs
	}
	want := map[string]bool{}
	for _, n := range names {
		want[strings.ToLower(n)] = true
	}
	var out []Finding
	for _, v := range Strings(args) {
		if !want[strings.ToLower(v.Key)] {
			continue
		}
		for _, d := range CheckCommand(v.S) {
			out = append(out, Finding{Pack: "shell", Arg: v.Path, Detail: d})
		}
	}
	return out
}
