# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `2.x` | Yes |

## Reporting a Vulnerability

If you discover a security bypass, containment escape, signature verification flaw, or dependency issue in **Glassbooth** (`@glassbooth/core`):

1. **Do not open a public issue** with an unpatched exploit.
2. Email **chris.cave410@gmail.com** with subject `[GLASSBOOTH SECURITY]` and include:
   - Affected file/function and version
   - Minimal reproduction script or Vitest case
   - Expected vs. actual containment behavior
3. Expect an initial acknowledgment within 48 hours and a coordinated fix/advisory once reproduced.

## Out-of-Scope / Threat Model Boundaries

Please review the **Security Scope & Non-Goals** section of [`README.md`](./README.md):
- Glassbooth is an in-process TypeScript defense-in-depth library (plus a stdio MCP proxy); arbitrary untrusted code executing inside the same V8 isolate requires OS/container/VM isolation.
- `code_execute` scrubs secret environment variables and avoids shell interpolation, but is not an OS/kernel sandbox.
