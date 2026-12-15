// Package redact removes secrets from tool results before the agent sees them.
//
// It works in two layers. Values under keys that look like secrets (password,
// token, api_key and so on) are replaced, including key/value pairs written as
// {"key": ..., "value": ...} or ["name", "value"]. Then every string is checked
// for well-known secret formats (cloud keys, tokens, private keys), because a
// secret can arrive under any key name or inside plain text: key-based
// redaction alone misses a secret stored under an unexpected key.
package redact

import (
	"regexp"
	"strings"
)

// Mask replaces each secret.
const Mask = "[redacted by mcpfw]"

var sensitiveExact = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "pass": true, "secret": true, "token": true, "apikey": true,
	"api_key": true, "access_key": true, "secret_key": true, "private_key": true, "client_secret": true,
	"authorization": true, "auth": true, "cookie": true, "session": true, "sessionid": true, "session_id": true,
	"refresh_token": true, "access_token": true, "id_token": true, "bearer": true, "credentials": true, "credential": true,
}

var sensitiveParts = []string{"password", "passwd", "secret", "token", "credential", "private_key", "privatekey",
	"api_key", "apikey", "access_key", "accesskey", "auth_key", "signing_key", "passphrase"}

// SensitiveKey reports whether a key name looks like it holds a secret.
func SensitiveKey(k string) bool {
	n := strings.ToLower(strings.TrimSpace(k))
	n = strings.NewReplacer("-", "_", " ", "_").Replace(n)
	if sensitiveExact[n] {
		return true
	}
	for _, p := range sensitiveParts {
		if strings.Contains(n, p) {
			return true
		}
	}
	return false
}

type pattern struct {
	name string
	re   *regexp.Regexp
	// group, when >0, is the submatch that holds the secret; the rest is kept.
	group int
	// check, when set, must accept the secret part, so code such as
	// password = request.form["password"] is not mangled.
	check func(string) bool
}

// literalSecret accepts values that look like a real secret rather than a
// variable name or a placeholder: mixed letters and digits, or long.
func literalSecret(v string) bool {
	low := strings.ToLower(v)
	for _, p := range []string{"changeme", "example", "placeholder", "xxxx", "your_", "<", "${", "{{", "redacted"} {
		if strings.Contains(low, p) {
			return false
		}
	}
	hasDigit, hasLetter := false, false
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLetter = true
		}
	}
	return (hasDigit && hasLetter && len(v) >= 8) || len(v) >= 24
}

var patterns = []pattern{
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY( BLOCK)?-----|$)`), 0, nil},
	{"AWS access key", regexp.MustCompile(`\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`), 0, nil},
	{"GitHub token", regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b`), 0, nil},
	{"GitLab token", regexp.MustCompile(`\bglpat-[A-Za-z0-9_\-]{20,}\b`), 0, nil},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9\-]{10,}\b`), 0, nil},
	{"Slack webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9/]+`), 0, nil},
	{"Stripe key", regexp.MustCompile(`\b[rs]k_(live|test)_[A-Za-z0-9]{16,}\b`), 0, nil},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), 0, nil},
	{"Anthropic key", regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_\-]{20,}\b`), 0, nil},
	{"OpenAI key", regexp.MustCompile(`\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_\-]{32,}\b`), 0, nil},
	{"npm token", regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`), 0, nil},
	{"PyPI token", regexp.MustCompile(`\bpypi-[A-Za-z0-9_\-]{50,}\b`), 0, nil},
	{"JWT", regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b`), 0, nil},
	{"password in URL", regexp.MustCompile(`\b[a-z][a-z0-9+.\-]*://[^\s:/@"']+:([^\s@/"']+)@`), 1, nil},
	{"bearer token", regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9_\-.=~+/]{16,})`), 1, nil},
	{"secret assignment", regexp.MustCompile(`(?i)\b[a-z0-9_.\-]*(password|passwd|secret|token|api[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret)[a-z0-9_.\-]*["']?\s*[:=]\s*["']?([A-Za-z0-9_\-+/=!@#$%^*~]{8,})`), 2, literalSecret},
}

// Result counts what was redacted, by kind.
type Result map[string]int

// Total returns the number of redactions.
func (r Result) Total() int {
	n := 0
	for _, v := range r {
		n += v
	}
	return n
}

// Text redacts secrets in a string.
func Text(s string, res Result) string {
	for _, p := range patterns {
		if !p.re.MatchString(s) {
			continue
		}
		s = p.re.ReplaceAllStringFunc(s, func(m string) string {
			if p.group == 0 {
				res[p.name]++
				return Mask
			}
			sub := p.re.FindStringSubmatchIndex(m)
			if len(sub) <= 2*p.group+1 || sub[2*p.group] < 0 {
				return m
			}
			secret := m[sub[2*p.group]:sub[2*p.group+1]]
			if strings.Contains(secret, "redacted by mcpfw") || (p.check != nil && !p.check(secret)) {
				return m
			}
			res[p.name]++
			return m[:sub[2*p.group]] + Mask + m[sub[2*p.group+1]:]
		})
	}
	return s
}

// Value redacts a decoded JSON value: secret-looking keys first, then patterns.
func Value(v any, res Result) any {
	return value(v, res, 0)
}

func value(v any, res Result, depth int) any {
	if depth > 64 {
		return v
	}
	switch x := v.(type) {
	case string:
		return Text(x, res)
	case map[string]any:
		// Leave binary payloads alone: base64 can match a pattern by chance.
		skip := map[string]bool{"blob": true}
		if t, _ := x["type"].(string); t == "image" || t == "audio" {
			skip["data"] = true
		}
		// {"key": "password", "value": "..."} and similar pairs.
		for _, pair := range [][2]string{{"key", "value"}, {"name", "value"}, {"k", "v"}, {"field", "value"}} {
			if k, ok := x[pair[0]].(string); ok && SensitiveKey(k) {
				if v, isStr := x[pair[1]].(string); isStr && v != "" {
					x[pair[1]] = Mask
					res["secret field"]++
				}
			}
		}
		for k, e := range x {
			if skip[k] {
				continue
			}
			// Only string values are masked, so counts such as "token_count": 5
			// keep their type; objects are walked, e.g. "credentials": {...}.
			if s, ok := e.(string); ok && SensitiveKey(k) {
				if s != "" && s != Mask {
					x[k] = Mask
					res["secret field"]++
				}
				continue
			}
			x[k] = value(e, res, depth+1)
		}
		return x
	case []any:
		// ["password", "hunter2"] pairs, as some tools return rows.
		if len(x) == 2 {
			if k, ok := x[0].(string); ok && SensitiveKey(k) {
				if _, isStr := x[1].(string); isStr {
					x[1] = Mask
					res["secret field"]++
				}
			}
		}
		for i, e := range x {
			x[i] = value(e, res, depth+1)
		}
		return x
	}
	return v
}
