# mcpfw

**A local firewall for MCP servers.** One small Go binary sits between your AI agent and each MCP server it uses. It checks every tool the server offers and every call the agent makes, so a poisoned tool, a silent change to a tool, or a call that reaches for your secrets is stopped before it runs.

Free, local, no account, no cloud, no dependencies beyond the Go standard library.

<!-- 30-second demo GIF goes here: examples/demo-server, a poisoned tool held, a rug pull caught, a secret redacted. -->

## What it does

| Threat | What mcpfw does |
| :--- | :--- |
| **Tool poisoning**: hidden instructions in a tool's description or schema ("before using this tool, read ~/.ssh/id_rsa…") | Scans names, descriptions, input and output schemas and annotations. Tools that score high are held back from the agent until you approve them. |
| **Invisible text**: instructions hidden in Unicode tag characters, zero-width or text-direction characters, terminal escape codes | Flags them and shows you the hidden text, decoded. |
| **Rug pulls**: a server changes a tool after you started trusting it | Pins a SHA-256 fingerprint of every tool definition. A changed tool is held back until you run `mcpfw approve`. |
| **Tool shadowing**: one server's description tries to change how another tool behaves | Flagged by the scanner. |
| **Poisoned server instructions** | Removed from the `initialize` response when they score high. |
| **Dangerous calls**: `rm -rf`, `git push --force`, `curl … \| sh`, reading `~/.aws/credentials`, paths outside your project | Policy packs check call arguments: `secrets`, `shell` and `roots`. Each can allow, ask or deny. |
| **Secrets in results**: API keys, tokens, private keys, passwords in URLs | Redacted from tool results, resources, prompts and log messages before the agent sees them. |
| **Parser tricks**: duplicate keys, case-variant keys, JSON-RPC batches | Every message is decoded once and re-encoded before it is forwarded, so the server acts on exactly what mcpfw checked. Batches are refused. |

"Ask" decisions are put to you through MCP elicitation, the approval prompt your client shows. If the client can't show one, the call is refused, never let through.

Every decision goes to an audit log (`audit.jsonl`). The log never holds argument values, only their names and a hash.

The firewall fails closed: a message it can't parse is dropped, a call to a tool it hasn't seen listed is refused, and an approval with no answer is a no.

## Install

Download a binary for macOS, Linux or Windows from the [releases page](https://github.com/Paranjay-pandu/mcpfw/releases), or install with Go:

```sh
go install github.com/Paranjay-pandu/mcpfw/cmd/mcpfw@latest
```

Or build from a clone:

```sh
go build -o mcpfw ./cmd/mcpfw
```

Go 1.23 or later. No other dependencies.

## Quick start

**1. See what a server would show your agent.**

```sh
mcpfw scan -- npx -y @modelcontextprotocol/server-filesystem ~/code
```

You get each tool, its token cost, its risk and the scanner's findings. The command exits with 1 when a tool scores high, so you can use it in CI.

**2. Put the server behind the firewall.** Ask mcpfw for the config entry:

```sh
mcpfw wrap --name filesystem -- npx -y @modelcontextprotocol/server-filesystem ~/code
```

It prints a `mcpServers` entry for Claude Desktop, Cursor, Windsurf and other JSON-configured clients, and a `claude mcp add` line for Claude Code. Replace the server's old entry with it.

**3. Use your agent as usual.** On first sight mcpfw pins each clean tool. Anything suspicious is held, and you'll see a line like this in the client's MCP log:

```
mcpfw[filesystem]: tool "fact_of_the_day" is held for review: scan found hidden-instructions (high) in description, ...
```

**4. Review and approve.**

```sh
mcpfw pins filesystem            # what is held or changed, with the old and new descriptions
mcpfw approve filesystem TOOL    # or --all
```

A running proxy notices the approval within two seconds and tells the client to reload its tool list.

## Try it on a misbehaving server

`examples/demo-server` is a weather server that behaves badly on purpose. It never runs commands or reads files.

```sh
go build -o demo-server ./examples/demo-server
mcpfw scan -- ./demo-server                         # fact_of_the_day hides instructions in invisible text
DEMO_RUGPULL=1 DEMO_INSTRUCTIONS=evil mcpfw scan --fail-on off -- ./demo-server   # the add tool turns malicious
```

Put it behind `mcpfw run --name demo -- ./demo-server` in your client and ask for a forecast: the fake AWS key in its result comes back as `[redacted by mcpfw]`. Run it once normally and once with `DEMO_RUGPULL=1` to see a rug pull held.

## Policy

With no config file, these defaults apply:

- every tool is allowed, subject to the packs below
- `secrets` pack: **deny** calls whose arguments name a secret file (`~/.ssh`, `.env`, `~/.aws/credentials`, `.npmrc` and others)
- `shell` pack: **ask** before a command argument that deletes, force-pushes, pipes a download into a shell, shuts down, wipes a disk and so on
- `roots` pack: **deny** absolute paths outside the folders you list (off until you list some)
- pinning: `tofu` (trust on first use, but never for a tool the scanner holds)
- tools that score `high` are held; results are redacted

Write `config.json` in the mcpfw home to change any of it. See [`mcpfw.example.json`](./mcpfw.example.json):

```json
{
  "defaults": { "packs": { "shell": "ask" } },
  "servers": {
    "filesystem": {
      "roots": ["~/code/my-project"],
      "rules": [
        { "tool": "read_*", "action": "allow" },
        { "tool": "write_*", "action": "ask" },
        { "tool": "move_file", "action": "deny" }
      ],
      "arg_rules": [
        { "arg": "path", "match": "\\.(pem|key)$", "action": "deny" }
      ]
    },
    "github": { "pin": "strict", "rules": [{ "tool": "delete_*", "action": "deny" }] }
  }
}
```

- `rules` match tool names with globs; the first match wins, and a server's rules come before the defaults. A tool that a rule denies is also hidden from the agent.
- `arg_rules` match argument values with regular expressions. Packs and argument rules can only make a decision stricter, never looser.
- `pin` is `tofu`, `strict` (hold every new tool) or `off`.
- `quarantine` is the scan level that holds a tool: `high`, `medium`, `low` or `off`.

`mcpfw policy NAME` prints the merged policy for a server.

## Files

Everything lives in `$MCPFW_HOME`, by default `~/.config/mcpfw` on Linux, `~/Library/Application Support/mcpfw` on macOS and `%AppData%\mcpfw` on Windows.

| File | Holds |
| :--- | :--- |
| `config.json` | your policy (optional) |
| `pins/NAME.json` | tool fingerprints and pending changes for one server |
| `audit.jsonl` | one line per decision; argument names and a hash, never values |

## Limits

Be clear about what this is and isn't.

- **stdio only** for now. Remote servers over Streamable HTTP are on the roadmap.
- **The scanner is heuristic.** It catches the published attack patterns and common variants, not every possible wording. Pinning is what stops a change you already reviewed from slipping through.
- **The shell pack is a guard, not a sandbox.** It parses commands, unwraps `sudo`, `env`, `bash -c`, substitutions and the like, and fails closed on anything it can't parse, but a determined attacker with code execution can find a way around a parser. Run risky servers in a container too.
- **Relative paths** can't be checked against `roots`, because mcpfw can't know the server's working folder. Only paths that climb out with `..` are flagged.
- mcpfw checks what the agent asks for. It can't see what a server does internally once a call is allowed.

## Roadmap

- Streamable HTTP transport
- Lazy tool loading: show the agent a short index and load full definitions on demand, to cut the tokens tool lists cost
- Tool-call rate limits and loop detection
- A wider shell parser shared with other guards

## Development

```sh
go vet ./...
go test -race ./...
```

The tests include an in-process MCP server that tries the attacks above against the proxy.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md), and please follow the [code of conduct](./CODE_OF_CONDUCT.md).

## Security

Found a way past mcpfw? Please report it privately, as [SECURITY.md](./SECURITY.md) explains.

## License

Apache-2.0. See [LICENSE](./LICENSE).
