// Command mcpfw is a local firewall for MCP servers. See README.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Paranjay-pandu/mcpfw/internal/audit"
	"github.com/Paranjay-pandu/mcpfw/internal/inspect"
	"github.com/Paranjay-pandu/mcpfw/internal/pin"
	"github.com/Paranjay-pandu/mcpfw/internal/policy"
	"github.com/Paranjay-pandu/mcpfw/internal/proxy"
	"github.com/Paranjay-pandu/mcpfw/internal/scan"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

const usage = `mcpfw: a local firewall for MCP servers

Usage:
  mcpfw run --name NAME -- COMMAND [ARGS...]   run a server behind the firewall (use this in your agent's MCP config)
  mcpfw scan [--json] -- COMMAND [ARGS...]     start a server, scan its tools and print a report
  mcpfw wrap --name NAME -- COMMAND [ARGS...]  print the MCP config entry that puts a server behind the firewall
  mcpfw pins [NAME]                            list servers, or one server's tools and their status
  mcpfw approve NAME (TOOL | --all)            approve held or changed tool definitions
  mcpfw forget NAME (TOOL | --all)             drop pins so tools are checked as new
  mcpfw policy NAME                            show the policy that applies to a server
  mcpfw version

Files live in $MCPFW_HOME (default: %s):
  config.json   policy (optional; built-in defaults apply without it)
  pins/         one file of tool fingerprints per server
  audit.jsonl   one line per decision
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintf(os.Stderr, usage, home())
		os.Exit(2)
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "run":
		code, err = cmdRun(os.Args[2:])
	case "scan":
		code, err = cmdScan(os.Args[2:])
	case "wrap":
		err = cmdWrap(os.Args[2:])
	case "pins":
		err = cmdPins(os.Args[2:])
	case "approve":
		err = cmdApprove(os.Args[2:])
	case "forget":
		err = cmdForget(os.Args[2:])
	case "policy":
		err = cmdPolicy(os.Args[2:])
	case "version", "--version", "-v":
		fmt.Println("mcpfw", version)
	case "help", "--help", "-h":
		fmt.Printf(usage, home())
	default:
		fmt.Fprintf(os.Stderr, "mcpfw: unknown command %q\n\n"+usage, os.Args[1], home())
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpfw:", err)
		if code == 0 {
			code = 1
		}
	}
	os.Exit(code)
}

func home() string {
	if h := os.Getenv("MCPFW_HOME"); h != "" {
		return h
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return ".mcpfw"
	}
	return filepath.Join(dir, "mcpfw")
}

// splitCommand separates flags from the server command after "--".
func splitCommand(args []string) ([]string, []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

type common struct {
	home   string
	config string
}

func (c *common) bind(fs *flag.FlagSet) {
	fs.StringVar(&c.home, "home", "", "folder for config, pins and audit log (default $MCPFW_HOME or "+home()+")")
	fs.StringVar(&c.config, "config", "", "policy file (default HOME/config.json)")
}

func (c *common) resolve() {
	if c.home == "" {
		c.home = home()
	}
	if c.config == "" {
		c.config = filepath.Join(c.home, "config.json")
	}
}

func cmdRun(args []string) (int, error) {
	flags, command := splitCommand(args)
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	var c common
	c.bind(fs)
	name := fs.String("name", "", "server name for pins, policy and logs (required)")
	if err := fs.Parse(flags); err != nil {
		return 2, err
	}
	c.resolve()
	if *name == "" {
		return 2, errors.New("run needs --name, e.g. mcpfw run --name github -- npx -y @modelcontextprotocol/server-github")
	}
	if err := pin.ValidName(*name); err != nil {
		return 2, err
	}
	if len(command) == 0 {
		return 2, errors.New("run needs the server command after --")
	}
	cfg, err := policy.Load(c.config)
	if err != nil {
		return 2, err
	}
	logger, err := audit.Open(filepath.Join(c.home, "audit.jsonl"), *name)
	if err != nil {
		return 1, fmt.Errorf("opening the audit log: %w", err)
	}
	defer logger.Close()

	cmd := exec.Command(command[0], command[1:]...)
	cmd.Stderr = os.Stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 1, err
	}
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("starting %s: %w", command[0], err)
	}
	logger.Log(audit.Event{Event: "start", Details: map[string]any{"command": command[0], "pid": cmd.Process.Pid, "version": version}})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	p := proxy.New(proxy.Options{
		Name:   *name,
		Policy: cfg.For(*name),
		Pins:   &pin.Store{Dir: c.home},
		Audit:  logger,
		Log:    os.Stderr,
	})
	runErr := p.Run(ctx, os.Stdin, os.Stdout, stdin, stdout)
	stdin.Close()

	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	var waitErr error
	select {
	case waitErr = <-waited:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		waitErr = <-waited
	}
	logger.Log(audit.Event{Event: "stop"})
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		return 1, runErr
	}
	var exitErr *exec.ExitError
	if errors.As(waitErr, &exitErr) {
		return exitErr.ExitCode(), nil
	}
	return 0, nil
}

func cmdScan(args []string) (int, error) {
	flags, command := splitCommand(args)
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	failOn := fs.String("fail-on", "high", "exit with status 1 when a tool has a finding at this severity or above (high, medium, low, off)")
	timeout := fs.Duration("timeout", inspect.Timeout, "time allowed for the server to answer")
	if err := fs.Parse(flags); err != nil {
		return 2, err
	}
	threshold, err := scan.ParseSeverity(*failOn)
	if err != nil {
		return 2, err
	}
	if len(command) == 0 {
		return 2, errors.New("scan needs the server command after --")
	}
	cmd := exec.Command(command[0], command[1:]...)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 1, err
	}
	var stderr strings.Builder
	cmd.Stderr = &limited{w: &stderr, n: 4000}
	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("starting %s: %w", command[0], err)
	}
	defer func() {
		stdin.Close()
		done := make(chan struct{})
		go func() { cmd.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			cmd.Process.Kill()
			<-done
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	rep, err := inspect.Run(ctx, stdin, stdout)
	if err != nil {
		if s := strings.TrimSpace(stderr.String()); s != "" {
			err = fmt.Errorf("%w\nserver stderr:\n%s", err, s)
		}
		return 1, err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		enc.Encode(rep)
	} else {
		printReport(os.Stdout, rep)
	}
	if threshold > 0 {
		for _, t := range rep.Tools {
			if scan.Max(t.Findings) >= threshold {
				return 1, nil
			}
		}
		if scan.Max(rep.Instructions) >= threshold {
			return 1, nil
		}
	}
	return 0, nil
}

type limited struct {
	w io.Writer
	n int
}

func (l *limited) Write(b []byte) (int, error) {
	if l.n > 0 {
		k := len(b)
		if k > l.n {
			k = l.n
		}
		l.w.Write(b[:k])
		l.n -= k
	}
	return len(b), nil
}

func printReport(w io.Writer, rep *inspect.Report) {
	name := rep.Server
	if name == "" {
		name = "(unnamed server)"
	}
	fmt.Fprintf(w, "%s %s: %d tools, about %d tokens of tool definitions\n\n", oneLine(name), oneLine(rep.Version), len(rep.Tools), rep.TotalTokens)
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "TOOL\tTOKENS\tRISK\tFINDINGS")
	for _, t := range rep.Tools {
		risk := t.Max
		if risk == "none" {
			risk = "-"
		}
		var rules []string
		seen := map[string]bool{}
		for _, f := range t.Findings {
			if !seen[f.Rule] {
				seen[f.Rule] = true
				rules = append(rules, f.Rule)
			}
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", oneLine(t.Name), t.Tokens, risk, strings.Join(rules, ", "))
	}
	tw.Flush()
	var details []string
	for _, f := range rep.Instructions {
		details = append(details, fmt.Sprintf("  [%s] server instructions: %s", f.Level, f.Detail))
	}
	for _, t := range rep.Tools {
		for _, f := range t.Findings {
			if f.Severity >= scan.Medium {
				details = append(details, fmt.Sprintf("  [%s] %s, %s: %s", f.Level, oneLine(t.Name), oneLine(f.Where), oneLine(f.Detail)))
			}
		}
	}
	if len(details) > 0 {
		fmt.Fprintln(w, "\nDetails:")
		for _, d := range details {
			fmt.Fprintln(w, d)
		}
	}
	fmt.Fprintf(w, "\n%d tool(s) high risk, %d medium. Token counts are estimates (about 4 characters per token).\n", rep.High, rep.Medium)
}

func cmdWrap(args []string) error {
	flags, command := splitCommand(args)
	fs := flag.NewFlagSet("wrap", flag.ContinueOnError)
	name := fs.String("name", "", "server name (required)")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if *name == "" || len(command) == 0 {
		return errors.New("usage: mcpfw wrap --name NAME -- COMMAND [ARGS...]")
	}
	if err := pin.ValidName(*name); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		self = "mcpfw"
	}
	runArgs := append([]string{"run", "--name", *name, "--"}, command...)
	entry := map[string]any{"mcpServers": map[string]any{*name: map[string]any{"command": self, "args": runArgs}}}
	b, _ := json.MarshalIndent(entry, "", "  ")
	fmt.Printf("JSON config (Claude Desktop, Cursor, Windsurf and others):\n%s\n\n", b)
	quoted := make([]string, len(runArgs))
	for i, a := range runArgs {
		quoted[i] = shellQuote(a)
	}
	fmt.Printf("Claude Code:\n  claude mcp add %s -- %s %s\n", shellQuote(*name), shellQuote(self), strings.Join(quoted, " "))
	return nil
}

func shellQuote(s string) string {
	if s != "" && strings.IndexFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("-_./:@=+,", r))
	}) < 0 {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func cmdPins(args []string) error {
	fs := flag.NewFlagSet("pins", flag.ContinueOnError)
	var c common
	c.bind(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c.resolve()
	store := &pin.Store{Dir: c.home}
	if fs.NArg() == 0 {
		files, _ := filepath.Glob(filepath.Join(c.home, "pins", "*.json"))
		if len(files) == 0 {
			fmt.Println("No servers pinned yet. Run one with `mcpfw run --name NAME -- COMMAND`.")
			return nil
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "SERVER\tTOOLS\tWAITING FOR APPROVAL")
		for _, f := range files {
			name := strings.TrimSuffix(filepath.Base(f), ".json")
			p, err := store.Load(name)
			if err != nil {
				fmt.Fprintf(tw, "%s\t?\t%v\n", name, err)
				continue
			}
			waiting := 0
			for _, t := range p.Tools {
				if t.Pending != "" {
					waiting++
				}
			}
			fmt.Fprintf(tw, "%s\t%d\t%d\n", name, len(p.Tools), waiting)
		}
		return tw.Flush()
	}
	p, err := store.Load(fs.Arg(0))
	if err != nil {
		return err
	}
	names := make([]string, 0, len(p.Tools))
	for n := range p.Tools {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		t := p.Tools[n]
		switch {
		case t.Pending != "" && t.Approved != "":
			fmt.Printf("CHANGED  %s\n  why: %s\n  was: %s\n  now: %s\n", oneLine(n), oneLine(t.PendingReason), oneLine(t.Previous), oneLine(t.Description))
		case t.Pending != "":
			fmt.Printf("HELD     %s\n  why: %s\n  description: %s\n", oneLine(n), oneLine(t.PendingReason), oneLine(t.Description))
		default:
			fmt.Printf("ok       %s\n", oneLine(n))
		}
	}
	return nil
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(scan.Visible(s)), " ")
}

func cmdApprove(args []string) error {
	return editPins("approve", args, func(p *pin.Server, tool string) (string, error) {
		done := p.Approve(tool, time.Now())
		if len(done) == 0 {
			return "", errors.New("nothing was waiting for approval")
		}
		return "approved: " + strings.Join(done, ", "), nil
	})
}

func cmdForget(args []string) error {
	return editPins("forget", args, func(p *pin.Server, tool string) (string, error) {
		n := p.Forget(tool)
		if n == 0 {
			return "", errors.New("no such tool")
		}
		return fmt.Sprintf("forgot %d tool(s); they will be checked as new next time", n), nil
	})
}

func editPins(verb string, args []string, fn func(*pin.Server, string) (string, error)) error {
	fs := flag.NewFlagSet(verb, flag.ContinueOnError)
	var c common
	c.bind(fs)
	all := fs.Bool("all", false, "every tool of the server")
	// Accept flags after the positional arguments too.
	var pos []string
	rest := args
	for len(rest) > 0 {
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	c.resolve()
	if len(pos) == 0 || (len(pos) == 1 && !*all) || (len(pos) == 2 && *all) || len(pos) > 2 {
		return fmt.Errorf("usage: mcpfw %s NAME (TOOL | --all)", verb)
	}
	tool := ""
	if len(pos) == 2 {
		tool = pos[1]
	}
	store := &pin.Store{Dir: c.home}
	p, err := store.Load(pos[0])
	if err != nil {
		return err
	}
	msg, err := fn(p, tool)
	if err != nil {
		return err
	}
	if err := store.Save(p); err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

func cmdPolicy(args []string) error {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	var c common
	c.bind(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	c.resolve()
	if fs.NArg() != 1 {
		return errors.New("usage: mcpfw policy NAME")
	}
	cfg, err := policy.Load(c.config)
	if err != nil {
		return err
	}
	e := cfg.For(fs.Arg(0))
	b, _ := json.MarshalIndent(e.Server, "", "  ")
	fmt.Printf("Policy for %q (config: %s):\n%s\n", fs.Arg(0), c.config, b)
	return nil
}
