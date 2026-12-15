# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-15

First release.

### Added
- `mcpfw run`: a stdio proxy between an MCP client and one server.
- Tool pinning (`tofu`, `strict`, `off`) that holds a changed tool until `mcpfw approve`.
- A scanner for poisoned tool definitions and server instructions: hidden instructions, imitation tags, invisible Unicode with the hidden text decoded, terminal escapes, secret-file paths, tool shadowing and exfiltration wording.
- Allow, ask and deny policy with tool rules, argument rules and the `secrets`, `shell` and `roots` packs. Ask uses MCP elicitation, or refuses when the client can't show a prompt.
- Secret redaction in tool results, resources, prompts and log messages.
- A JSONL audit log that never stores argument values.
- `mcpfw scan`, `wrap`, `pins`, `approve`, `forget` and `policy` commands.
- A misbehaving demo server for trying it out.

[Unreleased]: https://github.com/Paranjay-pandu/mcpfw/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Paranjay-pandu/mcpfw/releases/tag/v0.1.0
