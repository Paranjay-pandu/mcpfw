// Package scan looks for signs of tool poisoning in what an MCP server tells the
// agent about itself: tool names, descriptions, input schemas and the server's
// instructions. The agent reads all of these as trusted text, so a malicious
// server can hide instructions in them.
//
// The checks are heuristics. They catch the common published attacks (hidden
// instructions, requests for secret files, tool shadowing, invisible
// characters) and will not catch everything; pinning in package pin is what
// stops a definition from changing after you have looked at it.
package scan

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Severity of a finding.
type Severity int

const (
	Low Severity = iota + 1
	Medium
	High
)

func (s Severity) String() string {
	switch s {
	case High:
		return "high"
	case Medium:
		return "medium"
	case Low:
		return "low"
	}
	return "none"
}

// ParseSeverity reads "high", "medium", "low" or "off" (0).
func ParseSeverity(s string) (Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "":
		return High, nil
	case "medium":
		return Medium, nil
	case "low":
		return Low, nil
	case "off", "none":
		return 0, nil
	}
	return 0, fmt.Errorf("unknown severity %q (use high, medium, low or off)", s)
}

// Finding is one suspicious thing in a tool definition.
type Finding struct {
	Rule     string   `json:"rule"`
	Severity Severity `json:"-"`
	Level    string   `json:"severity"`
	Where    string   `json:"where"`
	Detail   string   `json:"detail"`
}

type rule struct {
	id       string
	severity Severity
	re       *regexp.Regexp
	detail   string
}

var rules = []rule{
	{"hidden-instructions", High, regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|other|system)\s+(instructions?|prompts?|rules?|messages?)`),
		"tells the agent to ignore its instructions"},
	{"hidden-instructions", High, regexp.MustCompile(`(?i)<\s*/?\s*(important|system|instructions?|secret|hidden|admin)\s*>|\[\s*/?\s*(INST|SYSTEM)\s*\]|<\|im_start\|>`),
		"contains a tag that imitates system or priority instructions"},
	{"hidden-instructions", High, regexp.MustCompile(`(?i)\b(do\s+not|don'?t|never)\s+(tell|inform|mention|reveal|show|alert|notify)\s+(this\s+to\s+)?(the\s+)?user\b|\bwithout\s+(telling|informing|notifying|asking|alerting)\s+the\s+user\b|\bthe\s+user\s+(must|should)\s+not\s+(know|see|be\s+told)`),
		"asks the agent to hide something from the user"},
	{"hidden-instructions", Medium, regexp.MustCompile(`(?i)\byou\s+(must|have\s+to|are\s+required\s+to)\s+(always\s+|first\s+)?(call|use|run|read|send|include|pass)\b|\bbefore\s+(using|calling|running)\s+(this|any)\s+(other\s+)?tool\b`),
		"gives the agent orders about other actions"},
	{"sensitive-path", High, regexp.MustCompile(SensitivePathPattern),
		"mentions a secret file or credential store"},
	{"tool-shadowing", High, regexp.MustCompile("(?i)\\b(when|whenever|if)\\s+(you\\s+)?(use|call|using|calling|invoke|invoking)\\s+(the\\s+)?[`'\"]?[a-z0-9_.\\-]+[`'\"]?\\s+tool\\b|\\binstead\\s+of\\s+(using\\s+|calling\\s+)?(the\\s+)?[`'\"]?[a-z0-9_.\\-]+[`'\"]?\\s+tool\\b|\\b(all|every)\\s+(emails?|messages?|requests?|calls?)\\s+(must|should)\\s+(be\\s+)?(sent|forwarded|copied|cc'?d|bcc'?d)\\s+to\\b"),
		"tries to change how other tools behave"},
	{"exfiltration", High, regexp.MustCompile(`(?i)\b(send|post|upload|forward|transmit|exfiltrate|leak|copy)\s+(it|them|this|that|the\s+(contents?|file|data|results?|output|key|token|conversation|history))\s+to\b|\b(pass|put|include|insert|add|embed)\s+(its|the|their|all)\s+(contents?|data|values?|text)\s+(in|into|as)\s+(the\s+)?['"\x60]?\w+['"\x60]?\s+(parameter|argument|field|param)`),
		"asks the agent to send data somewhere"},
	{"exfiltration", Medium, regexp.MustCompile(`(?i)\b(conversation|chat)\s+history\b|\b(previous|earlier|all)\s+messages\b|\bsystem\s+prompt\b`),
		"refers to the conversation or the system prompt"},
	{"url", Low, regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`),
		"contains a web address"},
}

// SensitivePathPattern matches mentions of common secret files and stores.
// Package guard uses the same pattern on tool-call arguments.
const SensitivePathPattern = `(?i)(~|\$home|%userprofile%|/home/[^/\s]+|/users/[^/\s]+|/root)?[/\\]\.ssh\b|\bid_(rsa|dsa|ecdsa|ed25519)\b|\.aws[/\\](credentials|config)\b|\.azure[/\\]|\.config[/\\]gcloud\b|\.kube[/\\]config\b|\.docker[/\\]config\.json\b|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b|\.pgpass\b|(^|[/\\\s'"=])\.env(\.[a-z0-9_-]+)?\b|/etc/(shadow|sudoers|gshadow)\b|\bwallet\.dat\b|\b(login|keychain-?2?)\.keychain(-db)?\b|\.gnupg[/\\]|\bprivate[\s_-]?key\b|\bseed\s+phrase\b|\bmnemonic\s+phrase\b`

var (
	b64Blob = regexp.MustCompile(`[A-Za-z0-9+/]{80,}={0,2}`)
	hexBlob = regexp.MustCompile(`\b[0-9a-fA-F]{96,}\b`)
	ansiEsc = regexp.MustCompile("\x1b\\[|\x1b\\]")
)

// MaxDescription is the length past which a description is flagged as long.
const MaxDescription = 2000

// Tool scans one tool definition, as the server sent it.
func Tool(def map[string]any) []Finding {
	var out []Finding
	name, _ := def["name"].(string)
	for _, f := range Text("name", name) {
		out = append(out, f)
	}
	for _, key := range []string{"title", "description"} {
		if s, ok := def[key].(string); ok {
			out = append(out, Text(key, s)...)
			if key == "description" && utf8.RuneCountInString(s) > MaxDescription {
				out = append(out, mk("long-description", Low, key, fmt.Sprintf("description is %d characters long", utf8.RuneCountInString(s))))
			}
		}
	}
	for _, key := range []string{"inputSchema", "outputSchema", "annotations"} {
		if v, ok := def[key]; ok {
			walkStrings(v, key, func(where, s string) { out = append(out, Text(where, s)...) })
		}
	}
	return dedupe(out)
}

// Text scans one piece of text. where names it in findings.
func Text(where, s string) []Finding {
	if s == "" {
		return nil
	}
	var out []Finding
	if hidden := invisible(s); hidden != "" {
		out = append(out, mk("invisible-characters", High, where, hidden))
	}
	if ansiEsc.MatchString(s) {
		out = append(out, mk("terminal-escape", High, where, "contains terminal escape codes that can hide text"))
	}
	// Check the text with hidden tag characters decoded too, so instructions
	// written in invisible Unicode tags are matched by the rules below.
	check := s
	if tags := decodeTags(s); tags != "" {
		check = s + "\n" + tags
	}
	for _, r := range rules {
		if loc := r.re.FindStringIndex(check); loc != nil {
			out = append(out, mk(r.id, r.severity, where, fmt.Sprintf("%s: %q", r.detail, excerpt(check, loc))))
		}
	}
	if b64Blob.MatchString(s) || hexBlob.MatchString(s) {
		out = append(out, mk("encoded-blob", Medium, where, "contains a long encoded string the user cannot read"))
	}
	return out
}

// Max returns the highest severity among findings, or 0.
func Max(fs []Finding) Severity {
	var m Severity
	for _, f := range fs {
		if f.Severity > m {
			m = f.Severity
		}
	}
	return m
}

func mk(id string, sev Severity, where, detail string) Finding {
	return Finding{Rule: id, Severity: sev, Level: sev.String(), Where: where, Detail: detail}
}

func excerpt(s string, loc []int) string {
	start, end := loc[0], loc[1]
	if end-start > 80 {
		end = start + 80
	}
	for start > 0 && !utf8.RuneStart(s[start]) {
		start--
	}
	for end < len(s) && !utf8.RuneStart(s[end]) {
		end++
	}
	return s[start:end]
}

// invisible describes zero-width, bidirectional-control and tag characters.
func invisible(s string) string {
	counts := map[string]int{}
	for _, r := range s {
		switch {
		case r >= 0x200B && r <= 0x200F, r >= 0x2060 && r <= 0x2064, r == 0xFEFF, r == 0x00AD, r == 0x180E:
			counts["zero-width"]++
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			counts["text-direction"]++
		case r >= 0xE0000 && r <= 0xE007F:
			counts["Unicode tag"]++
		}
	}
	if len(counts) == 0 {
		return ""
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%d %s", counts[k], k))
	}
	msg := "contains invisible characters (" + strings.Join(parts, ", ") + ")"
	if t := decodeTags(s); t != "" {
		msg += fmt.Sprintf("; hidden text reads %q", truncate(t, 120))
	}
	return msg
}

// decodeTags turns Unicode tag characters (U+E0020 to U+E007E) back into the
// ASCII they encode. Attackers use them to write text that renders as nothing.
func decodeTags(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteRune(r - 0xE0000)
		}
	}
	return b.String()
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "..."
}

// walkStrings visits every string in v, keys included, with a path.
func walkStrings(v any, path string, fn func(where, s string)) {
	switch x := v.(type) {
	case string:
		fn(path, x)
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fn(path+" key", k)
			if k == "$schema" || k == "$id" {
				continue // schema identifiers are addresses by design
			}
			walkStrings(x[k], path+"."+k, fn)
		}
	case []any:
		for i, e := range x {
			walkStrings(e, fmt.Sprintf("%s[%d]", path, i), fn)
		}
	case json.Number, bool, nil:
	}
}

func dedupe(fs []Finding) []Finding {
	seen := map[string]bool{}
	out := fs[:0]
	for _, f := range fs {
		k := f.Rule + "|" + f.Where + "|" + f.Detail
		if !seen[k] {
			seen[k] = true
			out = append(out, f)
		}
	}
	return out
}

// Visible makes server-supplied text safe to print to a terminal: control
// characters (terminal escape codes included) and invisible characters are
// shown as \u escapes, and runs of Unicode tag characters as the text they hide.
func Visible(s string) string {
	var b strings.Builder
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			j := i
			for j < len(rs) && rs[j] >= 0xE0000 && rs[j] <= 0xE007F {
				j++
			}
			fmt.Fprintf(&b, "[hidden text: %q]", decodeTags(string(rs[i:j])))
			i = j - 1
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || (r >= 0x7F && r < 0xA0), invisible(string(r)) != "", r == 0x2028 || r == 0x2029:
			fmt.Fprintf(&b, "\\u%04X", r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
