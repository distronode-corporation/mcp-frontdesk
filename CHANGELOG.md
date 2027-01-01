# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `clientMetadata.nat64Prefixes` names the NAT64 prefixes of your own network. Set it when the
  server reaches IPv4 hosts through NAT64 with a prefix other than the well-known `64:ff9b::/96`.
  The client metadata fetch then also judges an address in such a prefix by the IPv4 address inside.
  Without the setting nothing changes.

### Changed

- Development tools: minimatch 11.0.26 and glob 15.0.14. They come with c8, which measures the
  test coverage. The package installs neither, so nothing changes for anyone who uses it.
- The checks on `main` run on Linux and Windows. Pull requests, the merge queue and releases still
  run on macOS too.

## [0.2.0] - 2026-12-26

A server that cannot read its key says so instead of refusing the token, expired connections
leave the memory store, and a mistake in `clientIdHosts` is found at startup.

### Before you upgrade

- `createFrontdesk` throws a `FrontdeskConfigError` for a `clientIdHosts` entry that is not a
  bare host name in lower case. Check the list before you deploy (#41).
- The bearer gate answers `503 temporarily_unavailable` when the key provider fails, as it does
  when the rate limiter fails. If you watch for `401` answers, watch for `503` too: it means that
  the token was not judged, not that it is bad (#40).

### Fixed

- The bearer gate answers `503 temporarily_unavailable`, and reports the error to the reporter
  as `keys.verificationKey`, when the key provider throws while a token is verified. It used to
  answer `401 invalid_token`, as for a forged token, which sent clients into refresh after
  refresh while nothing was reported (#40).
- `MemoryGrantStore` drops expired rows of every family when a grant is inserted or rotated, at
  most once a minute. It used to drop them only for the family being rotated, so a revoked or
  abandoned connection stayed in memory for the life of the process. Lookups by token and by
  family no longer scan every row (#39).
- `createFrontdesk` refuses a `clientIdHosts` entry that is not a bare host name in lower case
  (`https://client.example.com`, `Client.example.com`, `client.example.com:443`, an IP literal, a
  wildcard, a trailing dot) with a `FrontdeskConfigError`. Such an entry used to be accepted and
  could then match no client, or not the one meant, so every connection was refused with no error
  at startup (#41).

### Changed

- SECURITY.md states response times: an acknowledgement within 2 working days, an assessment
  within 7 days, and for a confirmed vulnerability a fix or a mitigation within 30 days of the
  report. Commits in a pull request now carry a Developer Certificate of Origin sign-off
  matching their author, checked by the `dco` workflow; Dependabot's commits in its own pull
  requests and GitHub's "Update branch" merges are exempt (CONTRIBUTING.md).
- CONTRIBUTING.md has a Dependencies section: dependencies are pinned exactly and locked,
  Dependabot proposes npm and GitHub Actions updates weekly once a release is 14 days old (a
  security update skips that wait, once a fixed version exists), and `supply-chain.yml` runs
  `npm audit`, OSV-Scanner and GitHub's dependency review, under the organization's dependency
  policy.
- The README's check of a release against npm compares the files (`npm diff`) instead of the
  tarball's SHA-1, which differs between Node.js builds with a different zlib even when every file
  is the same. The README also says how to report a bug.
- CONTRIBUTING.md shows how to run the REUSE and EditorConfig checks locally, by
  @MuhammadArsalanSiddique in #49.
- Property tests for `readCapped` and `isPrivateOrReservedIpv4`, by @daocuong11 in #18 and #19.

### New Contributors

- @daocuong11 made their first contribution in #17
- @MuhammadArsalanSiddique made their first contribution in #49

## [0.1.0] - 2026-11-15

### Added

- `createFrontdesk`: discovery documents (RFC 8414, RFC 9728), authorization-request checks with
  Client ID Metadata Documents and PKCE S256, `approve` and `denialUrl` for the host's consent page,
  the token endpoint (`authorization_code` and `refresh_token` with rotation and reuse detection),
  `listGrants` and `revokeGrant`, and the bearer gate with 401 and 403 step-up challenges.
- An SSRF guard on the client metadata fetch: internal names refused, one resolution, private ranges
  refused, the connection pinned, no redirects, 5 seconds, 5 KB.
- `MemoryCodeStore` and `MemoryGrantStore`, and the store contract suite in `mcp-frontdesk/testing`.
- `keyProviderFromJwk`, `generateSigningJwk` and `publicJwk` for ES256 keys.
- The `claudeClients` preset.
- `mcp-frontdesk/experimental`: `createFence` for fencing untrusted text.
- `examples/basic-server` (not published): a runnable server on `node:http` with the official MCP
  TypeScript SDK, a demo sign-in and consent page, and an end-to-end test.

### Changed

These change behaviour that earlier pre-release builds of this branch had. Nothing was published
before 0.1.0.

- `CodeRecord` gains a required `authorizedAt`: the time the person approved access. It travels
  with the authorization code into the grant, so `isGrantActive` sees the consent time, not the
  exchange time. A custom `CodeStore` must now persist `authorizedAt` with the rest of the record.
- `sameResource` matches the resource indicator exactly, so an explicit `:443` (as in
  `https://mcp.example.com:443/mcp`) no longer matches `https://mcp.example.com/mcp`.
- Node.js 22.18 or later is required (`engines`), the oldest version the test matrix runs (22.18,
  then the latest 22 and 24, on Linux, macOS and Windows).
- `CodeStore` gains a tombstone for spent codes, so a replayed authorization code revokes the family
  its first redemption started (RFC 6749 section 4.1.2), still answered with `invalid_grant`.
  `take(codeHash, spent)` now takes a `SpentCode` (the family id, and a tombstone lifetime of the
  code's lifetime plus 10 minutes) and, when it returns the record, must leave that tombstone in the
  same atomic step; new `markReplayed(codeHash)` and `wasReplayed(codeHash)` flag and read it. A
  custom `CodeStore` must implement all of this; `createFrontdesk` refuses one that lacks the new
  methods, and the contract suite has cases for it. New audit event `code.replayed`, and the
  `grant.revoked` reason `code_reuse`.
- A grant family has an absolute lifetime: `maxFamilyLifetimeSeconds`, default 30 days
  (`DEFAULT_MAX_FAMILY_LIFETIME_SECONDS`), counted from the first sign-in. A refresh at or after it
  is refused with `invalid_grant` and revokes the family (`grant.revoked` reason `family_expired`),
  and no row's expiry runs past it. `GrantRecord` and `NewGrant` gain a required `familyCreatedAt`,
  the same on every row of a family: a custom `GrantStore` must persist it, and the contract suite
  checks it.
- A refresh request whose `scope` names a resource scope the grant does not hold is refused with
  `invalid_scope` (RFC 6749 section 6), decided only after the refresh token passed every check.
  It used to be ignored. A scope the server does not define at all is still `invalid_scope` before
  the token is looked up, as before. The grant's scopes, or fewer, still work, and are not narrowed.
- `maxFamilyLifetimeSeconds` is at most 365 days (`MAX_FAMILY_LIFETIME_SECONDS`); `createFrontdesk`
  refuses a larger value.
- `approve` fails closed when a hook throws (the clock included): reported, and answered
  `{ ok: false, kind: "unavailable" }` with no code minted, instead of the error escaping.
- The client metadata deadline aborts with a `TimeoutError` reason, and cancels a body still being
  read even when the host's fetch ignores the signal.
- `resourcePaths` entries the URL parser cannot read are refused with `FrontdeskConfigError`, not a
  raw `TypeError`.
- `codeStoreContract` checks that a tombstone lasts the lifetime `take` gave it, and takes an
  optional `{ sleep }` for stores on a test-controlled clock.
- The SSRF guard also refuses 192.88.99.0/24 (the deprecated 6to4 relay anycast block) and
  2001:10::/28 (ORCHIDv1).
