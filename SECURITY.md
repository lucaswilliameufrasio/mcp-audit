# Security

`mcp-audit` is read-only: it scans MCP configuration files and never prints
secret values. The only derived value is a short-lived HMAC used to detect when
the same credential appears in more than one server.

If you find a vulnerability, please report it privately through GitHub's
"Report a vulnerability" flow (Security tab) instead of opening a public issue.
Include the version, the affected command, and a minimal reproduction. Do not
attach real tokens or `.env` contents.
