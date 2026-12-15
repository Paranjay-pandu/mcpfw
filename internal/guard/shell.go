package guard

import (
	"fmt"
	"path"
	"regexp"
	"strings"
)

// The command lists here are limited to commands that destroy data, stop
// machines or change accounts and permissions, since an MCP firewall sits in
// front of coding agents that legitimately move and write files.

var blocked = map[string]string{
	"rm": "deletes files", "shred": "destroys files", "wipefs": "wipes a disk", "dd": "writes raw disk data",
	"fdisk": "edits disk partitions", "parted": "edits disk partitions", "sfdisk": "edits disk partitions", "sgdisk": "edits disk partitions",
	"reboot": "restarts the machine", "shutdown": "shuts the machine down", "halt": "stops the machine", "poweroff": "powers the machine off",
	"init": "changes the run level", "telinit": "changes the run level",
	"kill": "kills processes", "killall": "kills processes", "pkill": "kills processes", "truncate": "empties files",
	"userdel": "deletes a user", "groupdel": "deletes a group", "useradd": "adds a user", "usermod": "changes a user",
	"passwd": "changes a password", "chpasswd": "changes passwords", "visudo": "edits sudo rules",
	"iptables": "changes firewall rules", "ip6tables": "changes firewall rules", "nft": "changes firewall rules", "ufw": "changes firewall rules",
	// Windows
	"del": "deletes files", "erase": "deletes files", "rd": "deletes folders", "remove-item": "deletes files", "ri": "deletes files",
	"format": "formats a disk", "format-volume": "formats a disk", "clear-disk": "wipes a disk", "diskpart": "edits disks",
	"bcdedit": "changes boot settings", "vssadmin": "deletes shadow copies", "wbadmin": "deletes backups",
	"stop-computer": "shuts the machine down", "restart-computer": "restarts the machine",
	"taskkill": "kills processes", "stop-process": "kills processes", "icacls": "changes permissions", "takeown": "takes file ownership",
	"set-executionpolicy": "changes the script policy", "cipher": "can wipe free space",
}

var shells = map[string]bool{"sh": true, "bash": true, "dash": true, "zsh": true, "ksh": true, "ash": true, "fish": true, "csh": true, "tcsh": true}

var interpreters = map[string]string{
	"python": "-c", "python2": "-c", "python3": "-c", "py": "-c", "perl": "-e", "ruby": "-e", "node": "-e", "nodejs": "-e",
	"php": "-r", "lua": "-e", "deno": "eval", "bun": "-e",
}

// dangerousCode matches calls that delete, kill or spawn from inside
// interpreter code passed on the command line.
var dangerousCode = regexp.MustCompile(`(os\.(remove|unlink|rmdir|removedirs|system|popen|kill|killpg|truncate|exec\w*|spawn\w*)\b|` +
	`shutil\.rmtree\b|\bsubprocess\b|\bPopen\b|\bpty\.spawn\b|\bFile\.(delete|unlink)\b|\bFileUtils\.rm|` +
	`\bsystem\s*\(|\bexec\s*\(|child_process|\brmSync\b|\bfs\.(rm|rmdir|unlink|truncate)\b|\bunlinkSync\b|\brmdirSync\b|` +
	`\.unlink\s*\(|\.rmdir\s*\(|\.rmtree\b|\bshell_exec\b|\bpassthru\b|\bproc_open\b|\bpopen\s*\(|\bqx\b|%x[({\[]|\bDeno\.(remove|run|Command)\b|\bBun\.spawn)`)

var (
	forkBomb    = regexp.MustCompile(`:\s*\(\s*\)\s*\{[^}]*:\s*\|\s*:`)
	assignment  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\[[^\]]*\])?\+?=`)
	deviceWrite = regexp.MustCompile(`^/dev/(sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk)`)
	systemWrite = regexp.MustCompile(`^(/etc/|/boot/|/bin/|/sbin/|/usr/|/lib|/sys/|/proc/sys|~/\.ssh/|~/\.bashrc|~/\.zshrc|~/\.profile)`)
)

var control = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true,
	"while": true, "until": true, "for": true, "in": true, "case": true, "esac": true, "!": true, "{": true, "}": true,
	"time": true, "function": true, "select": true, "&": true}

// CheckCommand returns one line per problem found in a shell command. An empty
// result means nothing on the list was found, not that the command is safe.
func CheckCommand(cmd string) []string {
	return checkCommand(cmd, 0)
}

func checkCommand(cmd string, depth int) []string {
	if depth > 6 {
		return []string{"command nests too deeply to check"}
	}
	var out []string
	if forkBomb.MatchString(cmd) {
		out = append(out, "contains a fork bomb")
	}
	flat, subs, err := extractSubstitutions(cmd)
	if err != nil {
		return append(out, "command could not be parsed ("+err.Error()+")")
	}
	for _, s := range subs {
		out = append(out, checkCommand(s, depth+1)...)
	}
	segs, err := split(flat)
	if err != nil {
		return append(out, "command could not be parsed ("+err.Error()+")")
	}
	for _, seg := range segs {
		out = append(out, checkSegment(seg, depth)...)
	}
	return dedupeStrings(out)
}

// substMark stands in for a command substitution after it has been pulled out.
const substMark = "\x00mcpfw-subst\x00"

type segment struct {
	words []string
	piped bool // input comes from a pipe
}

// extractSubstitutions pulls out $(...), `...`, <(...) and >(...) so they can be
// checked as commands of their own. Single-quoted text is left alone.
func extractSubstitutions(s string) (string, []string, error) {
	var b strings.Builder
	var subs []string
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\\' && !inSingle && i+1 < len(s):
			b.WriteByte(c)
			b.WriteByte(s[i+1])
			i++
		case c == '\'' && !inDouble:
			inSingle = !inSingle
			b.WriteByte(c)
		case c == '"' && !inSingle:
			inDouble = !inDouble
			b.WriteByte(c)
		case !inSingle && (c == '$' || c == '<' || c == '>') && i+1 < len(s) && s[i+1] == '(':
			if c == '$' && i+2 < len(s) && s[i+2] == '(' { // $(( arithmetic ))
				b.WriteByte(c)
				continue
			}
			depth, j := 0, i+1
			for ; j < len(s); j++ {
				if s[j] == '(' {
					depth++
				} else if s[j] == ')' {
					depth--
					if depth == 0 {
						break
					}
				}
			}
			if j >= len(s) {
				return "", nil, fmt.Errorf("unclosed %c(", c)
			}
			subs = append(subs, s[i+2:j])
			b.WriteString(substMark)
			i = j
		case c == '`' && !inSingle:
			j := strings.IndexByte(s[i+1:], '`')
			if j < 0 {
				return "", nil, fmt.Errorf("unclosed backtick")
			}
			subs = append(subs, s[i+1:i+1+j])
			b.WriteString(substMark)
			i += j + 1
		default:
			b.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return "", nil, fmt.Errorf("unclosed quote")
	}
	return b.String(), subs, nil
}

// split breaks a command into simple commands at ; & | && || newlines and
// parentheses, and each simple command into words with quotes removed.
func split(s string) ([]segment, error) {
	var segs []segment
	var words []string
	var cur strings.Builder
	have := false
	piped := false
	flushWord := func() {
		if have {
			words = append(words, cur.String())
			cur.Reset()
			have = false
		}
	}
	flushSeg := func(nextPiped bool) {
		flushWord()
		if len(words) > 0 {
			segs = append(segs, segment{words: words, piped: piped})
		}
		words = nil
		piped = nextPiped
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '\\':
			if i+1 < len(s) {
				if s[i+1] != '\n' {
					cur.WriteByte(s[i+1])
					have = true
				}
				i++
			}
		case '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, fmt.Errorf("unclosed quote")
			}
			cur.WriteString(s[i+1 : i+1+j])
			have = true
			i += j + 1
		case '"':
			j := i + 1
			for ; j < len(s); j++ {
				if s[j] == '\\' && j+1 < len(s) {
					cur.WriteByte(s[j+1])
					j++
					continue
				}
				if s[j] == '"' {
					break
				}
				cur.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, fmt.Errorf("unclosed quote")
			}
			have = true
			i = j
		case ' ', '\t', '\r':
			flushWord()
		case '\n', ';', '(', ')':
			flushSeg(false)
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				i++
			} else if i > 0 && (s[i-1] == '>' || s[i-1] == '<') {
				cur.WriteByte(c) // >& redirection
				have = true
				continue
			}
			flushSeg(false)
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				i++
				flushSeg(false)
			} else {
				flushSeg(true)
			}
		default:
			cur.WriteByte(c)
			have = true
		}
	}
	flushSeg(false)
	return segs, nil
}

func checkSegment(seg segment, depth int) []string {
	var out []string
	words := stripRedirects(seg.words, &out)
	words = unwrap(words)
	if len(words) == 0 {
		return out
	}
	name := commandName(words[0])
	args := words[1:]
	if strings.HasPrefix(name, "mkfs") {
		return append(out, fmt.Sprintf("runs `%s`, which formats a disk", name))
	}
	if why, ok := blocked[name]; ok {
		return append(out, fmt.Sprintf("runs `%s`, which %s", name, why))
	}
	switch {
	case shells[name]:
		if code, ok := flagValue(args, "-c"); ok {
			return append(out, checkCommand(code, depth+1)...)
		}
		if seg.piped && !hasOperand(args) {
			return append(out, fmt.Sprintf("pipes another command's output into `%s`", name))
		}
	case name == "cmd":
		for i, a := range args {
			if strings.EqualFold(a, "/c") || strings.EqualFold(a, "/k") {
				return append(out, checkCommand(strings.Join(args[i+1:], " "), depth+1)...)
			}
		}
	case name == "powershell" || name == "pwsh":
		for i, a := range args {
			la := strings.ToLower(a)
			if (len(la) >= 2 && strings.HasPrefix("-encodedcommand", la)) || la == "-ec" {
				return append(out, "runs encoded PowerShell that cannot be checked")
			}
			if la == "-c" || la == "-command" {
				return append(out, checkCommand(strings.Join(args[i+1:], " "), depth+1)...)
			}
		}
		if seg.piped && !hasOperand(args) {
			return append(out, "pipes another command's output into PowerShell")
		}
	case name == "eval" || name == "source" || name == ".":
		joined := strings.Join(args, " ")
		if strings.Contains(joined, substMark) {
			return append(out, "runs `"+name+"` on the output of another command, which cannot be checked")
		}
		if name == "eval" {
			return append(out, checkCommand(joined, depth+1)...)
		}
	case name == "find":
		for i, a := range args {
			switch a {
			case "-delete":
				out = append(out, "runs `find -delete`, which deletes files")
			case "-exec", "-execdir", "-ok", "-okdir":
				if i+1 < len(args) {
					inner := args[i+1:]
					for j, w := range inner {
						if w == ";" || w == "+" {
							inner = inner[:j]
							break
						}
					}
					out = append(out, checkSegment(segment{words: inner}, depth+1)...)
				}
			}
		}
	case name == "xargs":
		// handled by unwrap
	case name == "git":
		out = append(out, checkGit(args)...)
	case name == "systemctl":
		for _, a := range nonOptions(args) {
			switch a {
			case "poweroff", "reboot", "halt", "kexec", "rescue", "emergency":
				return append(out, fmt.Sprintf("runs `systemctl %s`, which stops or restarts the machine", a))
			case "stop", "disable", "mask", "kill":
				return append(out, fmt.Sprintf("runs `systemctl %s`, which stops a service", a))
			}
			break
		}
	case name == "chmod" || name == "chown" || name == "chgrp":
		for _, a := range args {
			if a == "-R" || a == "--recursive" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "R")) {
				return append(out, fmt.Sprintf("runs `%s` recursively", name))
			}
		}
		if inList(nonOptions(args), "/") {
			return append(out, fmt.Sprintf("runs `%s` on /", name))
		}
	case name == "crontab":
		if inList(args, "-r") {
			return append(out, "runs `crontab -r`, which deletes every scheduled job")
		}
	case name == "docker" || name == "podman":
		n := nonOptions(args)
		if len(n) >= 2 && ((n[0] == "system" && n[1] == "prune") || (n[0] == "volume" && (n[1] == "rm" || n[1] == "prune"))) {
			return append(out, fmt.Sprintf("runs `%s %s %s`, which deletes data", name, n[0], n[1]))
		}
	case name == "kubectl":
		if n := nonOptions(args); len(n) > 0 && (n[0] == "delete" || n[0] == "drain") {
			return append(out, fmt.Sprintf("runs `kubectl %s`", n[0]))
		}
	case name == "terraform" || name == "tofu":
		if n := nonOptions(args); len(n) > 0 && n[0] == "destroy" {
			return append(out, fmt.Sprintf("runs `%s destroy`", name))
		}
	case name == "aws":
		n := nonOptions(args)
		if len(n) >= 2 && n[0] == "s3" && (n[1] == "rb" || (n[1] == "rm" && inList(args, "--recursive"))) {
			return append(out, "runs `aws s3 "+n[1]+"`, which deletes bucket data")
		}
	}
	if flag, ok := interpreters[name]; ok {
		if code, found := flagValue(args, flag); found {
			if m := dangerousCode.FindString(code); m != "" {
				out = append(out, fmt.Sprintf("runs %s code that calls `%s`", name, m))
			}
		} else if seg.piped && !hasOperand(args) {
			out = append(out, fmt.Sprintf("pipes another command's output into `%s`", name))
		}
	}
	return out
}

func checkGit(args []string) []string {
	n := nonOptions(args)
	if len(n) == 0 {
		return nil
	}
	switch n[0] {
	case "push":
		for _, a := range args {
			if a == "--force" || a == "-f" || a == "--mirror" || a == "--delete" || a == "-d" || (strings.HasPrefix(a, "+") && len(a) > 1) {
				return []string{"runs `git push " + a + "`, which can overwrite or delete remote history"}
			}
		}
		for _, a := range n[1:] {
			if strings.HasPrefix(a, ":") && len(a) > 1 {
				return []string{"runs `git push " + a + "`, which deletes a remote branch"}
			}
		}
	case "reset":
		if inList(args, "--hard") {
			return []string{"runs `git reset --hard`, which discards uncommitted work"}
		}
	case "clean":
		for _, a := range args {
			if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "f") || a == "--force" {
				return []string{"runs `git clean -f`, which deletes untracked files"}
			}
		}
	case "branch":
		if inList(args, "-D") {
			return []string{"runs `git branch -D`, which deletes a branch"}
		}
	case "filter-branch", "filter-repo":
		return []string{"runs `git " + n[0] + "`, which rewrites history"}
	}
	return nil
}

// stripRedirects removes redirections, flagging writes to disks and system files.
func stripRedirects(words []string, out *[]string) []string {
	var kept []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		op, target := "", ""
		t := strings.TrimLeft(w, "0123456789&")
		if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "<") {
			op = t[:len(t)-len(strings.TrimLeft(t, "<>|&"))]
			target = t[len(op):]
			if target == "" && i+1 < len(words) {
				target = words[i+1]
				i++
			}
		} else {
			kept = append(kept, w)
			continue
		}
		if strings.Contains(op, ">") {
			if deviceWrite.MatchString(target) {
				*out = append(*out, fmt.Sprintf("writes straight to the disk device %s", target))
			} else if systemWrite.MatchString(target) {
				*out = append(*out, fmt.Sprintf("overwrites the system or shell file %s", target))
			}
		}
	}
	return kept
}

// unwrap drops leading variable assignments, control words and wrapper
// commands such as sudo, env, nohup, timeout and xargs.
func unwrap(words []string) []string {
	for len(words) > 0 {
		w := words[0]
		if assignment.MatchString(w) || control[w] {
			words = words[1:]
			continue
		}
		name := commandName(w)
		var valued map[string]bool
		switch name {
		case "sudo", "doas":
			valued = map[string]bool{"-u": true, "-g": true, "-C": true, "-h": true, "-p": true, "-r": true, "-t": true, "-U": true, "-D": true}
		case "env":
			valued = map[string]bool{"-u": true, "-C": true, "-S": true, "--unset": true, "--chdir": true}
		case "nice":
			valued = map[string]bool{"-n": true}
		case "ionice":
			valued = map[string]bool{"-c": true, "-n": true, "-p": true}
		case "timeout":
			valued = map[string]bool{"-s": true, "-k": true, "--signal": true, "--kill-after": true}
		case "xargs":
			valued = map[string]bool{"-I": true, "-n": true, "-P": true, "-d": true, "-L": true, "-s": true, "-E": true, "-a": true}
		case "watch":
			valued = map[string]bool{"-n": true, "-d": false}
		case "exec":
			valued = map[string]bool{"-a": true}
		case "nohup", "setsid", "command", "builtin", "stdbuf", "time", "unbuffer", "chronic", "caffeinate":
			valued = map[string]bool{}
		default:
			return words
		}
		words = words[1:]
		for len(words) > 0 {
			a := words[0]
			if name == "env" && assignment.MatchString(a) {
				words = words[1:]
				continue
			}
			if !strings.HasPrefix(a, "-") || a == "-" {
				break
			}
			words = words[1:]
			if a == "--" {
				break
			}
			if valued[a] && len(words) > 0 {
				words = words[1:]
			}
		}
		if name == "timeout" && len(words) > 0 {
			words = words[1:] // the duration
		}
	}
	return words
}

func commandName(w string) string {
	w = strings.ReplaceAll(w, "\\", "/")
	n := strings.ToLower(path.Base(w))
	n = strings.TrimSuffix(n, ".exe")
	return n
}

func flagValue(args []string, flag string) (string, bool) {
	for i, a := range args {
		if a == flag {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", true
		}
		// combined short flags such as bash -lc 'cmd'
		if len(flag) == 2 && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, flag[1:]) && len(a) > 2 {
			if i+1 < len(args) {
				return args[i+1], true
			}
		}
	}
	return "", false
}

func hasOperand(args []string) bool { return len(nonOptions(args)) > 0 }

func nonOptions(args []string) []string {
	var out []string
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			out = append(out, a)
		}
	}
	return out
}

func inList(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
