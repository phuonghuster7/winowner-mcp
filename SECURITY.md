# Security policy

## Supported status

The source on this development branch targets **v1.2.0**. A version in source is not a published release; consult [GitHub Releases](https://github.com/phuonghuster7/winowner-mcp/releases) for published artifacts. The legacy v1.0.0-rc3 candidate does not establish support for older internal builds. Neither a release nor CI is a public security certification.

## Private vulnerability disclosure

Do not disclose attack details, credentials or identifiable logs in public GitHub issues. Prefer the repository's **Security → Report a vulnerability** private reporting channel if enabled; otherwise establish a private channel with the repository maintainer through GitHub before sending details.

## Critical boundaries

- Bind MCP/backend/console ports to **127.0.0.1** and expose them only through explicitly configured authenticated channels.
- Verify OAuth owner identity and operation-level scopes; a client name alone is not authorization.
- Default to read_only and use bounded capability grants, durable revocation and least privilege.
- Single-Owner Private Tunnel mode keeps the static `gateway_caller.token` strictly `READ`-only; host-confirmed `Scoped`/`Owner` access mints a separate bounded-TTL (8h default, auto-renewing 900s capability grants), ACL-protected, revocable signed session token strictly for personal single-owner tunnels (never for multi-user or shared workspaces — use OAuth 2.1 for multi-client isolation).
- **OWNER_GLOBAL_FILESYSTEM** is highly privileged, opt-in, owner-only, logged and revocable; it does not grant administrator rights or bypass NTFS/UAC.
- Keep source-control histories and release artifacts free of credentials, signed grants, machine-local tunnel config, personal paths and runtime state.
- Treat tool execution and third-party code as workstation code execution, not isolated execution.
- Regex-based SEC-04 command blocking is an accident guard only, not a security boundary. Privileged commands still require owner-scoped authorization, Windows ACLs and process isolation; risk remains for intentionally approved arbitrary execution.
- Public-source CI runs a vulnerability audit of the pinned Python runtime dependencies; advisory status may change after a release and cannot certify the entire application as secure.
- Use the existing emergency stop, immutable backups when appropriate, and durable audit records.

## Incident response

Disconnect cloud tunnel access, activate the local emergency stop, revoke affected OAuth grants, rotate any leaked credentials, inspect audit logs privately and restore a known-good configuration.

## Publication risk

Historical private Git commits once included host-specific tunnel config and binaries. Publishing the old private history without a complete scrub is unsafe even if the HEAD zip scanner passes. A new single-commit clean public snapshot is preferable to publishing any original history.