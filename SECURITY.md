# Security policy

mcpfw is a security tool, so a bypass is a bug we want to hear about.

## Reporting

Please report a way past mcpfw privately, through GitHub's **Report a vulnerability** button on this repository's Security tab, rather than in a public issue. Include the MCP traffic or the tool definition that gets through, and the mcpfw version (`mcpfw version`).

You'll get a reply within a week. Once a fix is released, you're welcome to publish your finding, and we'll credit you unless you'd rather not.

## Scope

In scope: anything that lets a tool, a call or a secret past a check that the README says mcpfw makes, and any way a server or client can crash or hang the proxy.

Known limits listed in the README (stdio only, heuristic scanning, the shell pack being a guard and not a sandbox, relative paths and `roots`) are not bypasses on their own, though better ideas for them are welcome as issues.
