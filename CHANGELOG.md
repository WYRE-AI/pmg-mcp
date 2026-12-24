# Changelog

## [Unreleased]

### Security (round-4 re-review)
- PMG_BASE_URL has no default: http mode exits at startup when it is unset; stdio starts and every tool returns is_error.
- Release image is published to ghcr.io/wyre-ai/pmg-mcp.
- `.env.example` comments out MCP_ALLOWED_HOSTS.
- gitleaks allowlist narrowed from whole test/smoke paths to the specific fake fixture values.

### Security

- Upgrade busybox in the container image to 1.37.0-r35 or later (`apk upgrade --no-cache busybox busybox-binsh` in the runtime stage). This clears CVE-2026-124747 (high), CVE-2026-38753 and CVE-2026-38755 (medium), and CVE-2025-60876 (low), which the `node:22-alpine` base still ships as busybox 1.37.0-r31.
- Bump vite to 8.4.3 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).
- Gateway mode requires `CONDUIT_S2S_SECRET` >= 32 chars and rejects placeholders at startup.
- `MCP_ALLOWED_HOSTS` Host-header check (DNS-rebinding protection) before `/mcp`; 1 MiB body limit (413).
- Path parameters are now actually substituted (previously `{param}` never matched) with percent-encoding and rejection of empty/`.`/`..`/`/` values.
- Exactly one re-auth retry on `401`; ticket cache keyed by SHA-256 with LRU cap (100) and expiry sweep; undeclared arguments are no longer forwarded.
- CI reusable-workflow refs point at the `wyre-technology`/`WYRE-AI` orgs; `mcp-assert.yml` has `permissions: contents: read`; added `.dockerignore`.
- Removed Driversnote copy-paste leftovers (`DRIVERSNOTE_TOOL_TIERS`, names, log lines).
- 30 s upstream timeout, CA-aware ticket fetch, cached undici Agent, guarded ticket JSON parse.

### Fixed
- Registry metadata: `repository.source` in `server.json` is set to `github` so MCP Registry schema validation passes.
- HTTP `AUTH_MODE=gateway`: per-request gateway credentials now reach the tool handler (the CallTool handler previously read env credentials); gateway mode never falls back to env.
- Gateway header lookup is case-insensitive (Node lowercases incoming header names).
- Ticket cache is keyed per (baseUrl, user, password) so tickets are never shared across gateway users.

### Added
- Gateway-mode regression tests and an HTTP gateway smoke check; `.gitleaks.toml` allowlisting fake test credentials.

### Changed

- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

