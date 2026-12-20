# Review instructions

Failure in mcp-frontdesk means a token is issued or accepted that should not be (wrong audience, expired, unsigned, replayed), or a signing key or refresh token leaks. That's always Important.

- A claim about behavior needs a file and a line as evidence.
- If a bug is part of a pattern, say so, so every case gets fixed.
- When token issue (`src/access-token.ts`, `src/token-endpoint.ts`) or the token check (`src/gate.ts`) changes, check audience, expiry and signature checks on every path.
- Read SECURITY.md before judging anything security-shaped; it states what this repo protects.
- Skip lockfiles and anything CI already checks.
- Style and naming are a Nit. Report five of those at most.
