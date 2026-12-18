# CertLint

> Audit X.509 TLS certificates, CSRs, chains, and PEM keys in CI for SHA-1, expiry, and weak keys.

**Live Browser Tool, Rule Docs & Hosted Team Workspaces:** [https://certlint.borean.dev](https://certlint.borean.dev)

## Quick Start (CLI)

```bash
bun run src/cli.ts --help
```

## GitHub Action

```yaml
- uses: borean-dev/certlint@v1
```

## Model Context Protocol (MCP) Server

Run natively over stdio under Node (`node` via the `.mcpb` Desktop Extension in Releases) or `bun run src/mcp.ts`:

- `audit_x509_pem`
- `inspect_tls_chain`

## Zero Dependencies

Pure TypeScript engine and MCP stdio server — zero runtime npm dependencies.

## License

MIT — © 2026 [Borea](https://borean.dev)
