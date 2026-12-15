# Contributing to mcpfw

Thanks for helping. mcpfw is small on purpose, so the bar for a change is: it makes a real attack harder, or it makes the tool easier to use, without adding a dependency.

## Found a way past mcpfw?

Don't open a public issue. Report it privately as [SECURITY.md](./SECURITY.md) explains.

## Before you write code

- **Bug:** open an issue with the MCP traffic or tool definition that shows it, and what you expected.
- **New scanner rule or shell pattern:** open an issue first with a real example (a published attack, a CVE, a write-up). Rules that flag ordinary tool descriptions do more harm than good, so each new rule needs a test that it stays quiet on clean text.
- **Bigger change** (a new transport, a new pack, a config change): open an issue to agree the design before you build it.

## Working on the code

You need Go 1.23 or later. There are no other dependencies, and new ones need a very good reason.

```sh
go vet ./...
go test -race ./...
go build -o mcpfw ./cmd/mcpfw
go build -o demo-server ./examples/demo-server
./mcpfw scan -- ./demo-server     # should report fact_of_the_day as high
```

The code is laid out by job:

| Folder | Does |
| :--- | :--- |
| `internal/rpc` | reads and writes JSON-RPC messages |
| `internal/proxy` | sits between client and server and applies everything below |
| `internal/scan` | scores tool definitions and server instructions |
| `internal/pin` | fingerprints tools and keeps the pins files |
| `internal/policy` | loads the config and decides allow, ask or deny |
| `internal/guard` | the `secrets`, `shell` and `roots` packs |
| `internal/redact` | removes secrets from results |
| `internal/audit` | writes the audit log |
| `cmd/mcpfw` | the command line |

## Pull requests

- One change per pull request, with a test that fails without it.
- Keep the proxy failing closed: when in doubt, block and explain why.
- Never let a raw argument value reach the audit log.
- Run `gofmt`, `go vet` and `go test -race` before you push.
- Describe what a user would see before and after the change.

By contributing, you agree that your work is licensed under the [Apache-2.0 licence](./LICENSE) of this project.
