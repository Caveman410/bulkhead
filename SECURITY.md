# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Reporting a Vulnerability

If you discover a security bypass, containment escape, signature verification flaw, or dependency issue in **BULKHEAD** (`@bulkhead/agent-security`):

1. **Do not open a public issue** with an unpatched exploit.
2. Email **chris.cave410@gmail.com** with subject `[BULKHEAD SECURITY]` and include:
   - Affected file/function and version
   - Minimal reproduction script or Vitest case
   - Expected vs. actual containment behavior
3. Expect an initial acknowledgment within 48 hours and a coordinated fix/advisory once reproduced.

## Out-of-Scope / Threat Model Boundaries

Please review the **Security Scope & Non-Goals** section of [`README.md`](./README.md):
- BULKHEAD is an in-process TypeScript library; arbitrary untrusted code executing inside the same V8 isolate requires OS/container/VM isolation.
- `code_execute` scrubs secret environment variables and avoids shell interpolation, but is not an OS/kernel sandbox.
