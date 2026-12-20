# Review instructions

Failure in mcp-frontdesk means a token is issued or accepted that should not be (wrong audience, expired, unsigned, replayed), or a signing key or refresh token leaks. That's always Important. These are examples, not the whole list.

- A claim about behavior needs a file and a line as evidence.
- If a bug is part of a pattern, say so, so every case gets fixed.
- When token issue (`src/access-token.ts`, `src/token-endpoint.ts`, `src/grants.ts`) or the token check (`src/gate.ts`) changes, check issuer, audience, expiry and signature checks on every path.
- Read SECURITY.md and SECURITY-MODEL.md before judging anything security-shaped; they state what this repo protects.
- Skip lockfiles (but flag a new package, a changed source or integrity, or an install script in one), and findings that only repeat what a CI check already reports.
- Style and naming are a Nit. Report five of those at most.
