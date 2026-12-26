# Contributing

Thank you for helping. Some ground rules keep the package small and trustworthy.

New here? Issues labelled [good first issue](https://github.com/distronode-corporation/mcp-frontdesk/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22) are small, well scoped and need no access beyond this repository.

## Principles

- **Fail closed.** When a check cannot be completed (a store error, a missing key, a hook that
  throws), refuse. Never issue a code or a token on a path that skipped a check.
- **No oracle.** Every refusal of a code or a refresh token at the token endpoint stays the same
  `invalid_grant`. Reasons go to the audit sink.
- **No test-mode bypasses.** Tests inject what they need (a resolver, a clock, a store).
- **No product defaults.** Anything a host might differ on is configuration.
- **Runtime dependencies are pinned exactly.** Today that is `jose`. Adding one needs a very good
  reason, written down in `DECISIONS.md`.
- **TypeScript with erasable syntax only**, so Node runs the sources directly in tests.

## Setup

Node.js 22.18 or later (the tests run the TypeScript sources with Node's type stripping).

```sh
npm ci
npm run lint
npm run typecheck
npm run test:coverage   # 100% lines, statements, functions and branches in every src/ file, enforced
npm pack --dry-run

# The example server and its end-to-end test, against the build above
npm run build
cd examples/basic-server && npm ci && npm run typecheck && npm test
```

## Style

Code follows oxlint's `correctness` rules (oxlint's own rules and its ports of the ESLint,
typescript-eslint and unicorn rules, for code that is outright wrong), configured in `.oxlintrc.json`, and TypeScript's
`strict` mode with the extra checks in `tsconfig.json` (unused locals and parameters included; prefix
a parameter an interface makes you take with `_`). Formatting follows `.editorconfig`, and CI checks
every tracked file against it with
[editorconfig-checker](https://github.com/editorconfig-checker/editorconfig-checker) 4.0.2, the version CI uses (download the 4.0.2 release binary from
that project, put it on your `PATH`, and run it with
no arguments from the repository root to check locally). CI runs `npm run lint` (warnings fail it
too), the EditorConfig check and `npm run typecheck` in the test jobs, and a pull request that fails
any of them does not merge. A rule is never switched off for one line to make a
change pass; fix the code, or argue for changing the config in the pull request.

## Tests

- A pull request that adds or changes functionality adds tests for it to the automated suite, and
  a bug fix adds a test that fails without the fix. The 100% coverage floor makes the first half
  hard to skip; the second half is on the reviewer.
- Coverage is held at 100% for each file on its own (`c8`, configured in `.c8rc.json`), so a file
  no test loads fails it. There are no coverage-ignore comments and no excluded source files: a
  branch no test can reach is dead code, and is deleted.
- No test waits on the wall clock for its outcome. Use mock timers (`t.mock.timers`) or wait for
  the event itself; at 100% there is no margin for a run that is slow.
- The tests run with `--throw-deprecation`, so a call to a deprecated Node.js API fails them.
- A flaky test is a bug. Fix the cause; do not add retries or loosen assertions.
- Tests never touch the network: client metadata comes from an injected fetch or a local server.

## Changes

- Update `SPEC.md` when behaviour changes, and `CHANGELOG.md` for anything user-visible.
- Use only synthetic examples: `example.com`, `https://mcp.example.com/mcp`, `user-1`. Never include
  real hosts, account ids, tokens or keys.
- Security issues go through private vulnerability reporting (see `SECURITY.md`), not public issues.

Every tracked file carries its licence in machine-readable form, checked
by `reuse lint` in CI. A new file needs either an SPDX header at the top
of the file (`SPDX-FileCopyrightText` and `SPDX-License-Identifier`, as
in the existing sources) or an entry in `REUSE.toml` covering it, for
files that cannot carry a header. To check locally, install the tool
(`pipx install reuse`, or `pip install reuse`) and run `reuse lint` from
the repository root. If it reports a file without copyright or licence
information, add the header with
`reuse annotate --license Apache-2.0 --copyright "Distronode Corporation" --exclude-year <file>`
(the project licence is in `LICENSES/`), or cover the file in
`REUSE.toml` instead.

## Dependencies

Dependencies are pinned exactly in `package.json` and locked in `package-lock.json` (and
`examples/basic-server/package-lock.json` for the example), which CI installs with `npm ci`;
[DECISIONS.md](DECISIONS.md#dependencies) says why each one is there. Dependabot proposes npm and
GitHub Actions updates weekly, once a release is 14 days old (a security update skips that
wait, once a fixed version exists). `supply-chain.yml` runs `npm audit`, OSV-Scanner and
GitHub's dependency review. Choosing, pinning and tracking a dependency follows the organization's
[dependency policy](https://github.com/distronode-corporation/.github/blob/main/GOVERNANCE.md#dependencies).

## Commits and pull requests

By opening a pull request you agree that your contribution is licensed under the Apache License,
Version 2.0, as section 5 of that licence describes.

Every commit carries a [Developer Certificate of Origin](https://developercertificate.org/)
sign-off: a `Signed-off-by:` line that matches the commit author's name and email exactly,
apart from letter case. A plain `git commit -s` writes one from your git `user.name` and
`user.email`, so it matches when those are the author's; when they differ, the `dco` check
fails. A commit someone else wrote needs their sign-off, not yours. It certifies that you wrote
the change, or otherwise have the right to submit it under the project's licence. The `dco`
check fails a pull request with a commit that lacks one; to fix your own commits, set
`user.name` and `user.email` to yours and run
`git commit --amend --no-edit --allow-empty -s --reset-author` for the last commit, when it is
the only one without a sign-off, or, when every commit on the branch is yours and none is a
merge, fix them all, where `<base>` is the base commit the failed check prints: run,
if your clone is shallow (`git rev-parse --is-shallow-repository` prints `true`),
`git fetch --unshallow <fork-url> <branch>` with your fork's URL and the pull request's branch,
and go on only once the check above prints `false` (unshallowing from this repository cannot
fetch commits that exist only in your fork), then
`git fetch https://github.com/distronode-corporation/mcp-frontdesk.git <base>`, then
`git rebase --reapply-cherry-picks --empty=keep --exec 'git commit --amend --no-edit --allow-empty -s --reset-author' <base>`
(it keeps a commit even when its patch is already upstream, resets the author of every commit
it replays, and drops merge commits with any change made inside one), then
`git push --force-with-lease=<branch>:<head> <remote> HEAD:<branch>`, where `<remote>` is your
fork's remote and `<head>` the head commit the failed check prints, so the push replaces only
that commit whatever your local branch is called.
Dependabot's commits in its own
pull requests are exempt, and so is a merge commit that only joins its parents, as GitHub's
"Update branch" makes. The organization's
[CONTRIBUTING.md](https://github.com/distronode-corporation/.github/blob/main/CONTRIBUTING.md#sign-off-developer-certificate-of-origin)
has the details.

Documentation moves with the code: a pull request that changes behaviour changes the README,
`SPEC.md` or `SECURITY-MODEL.md` that describes it in the same pull request. A known mismatch
between the docs and the code is a bug; open an issue for it.

The project's roles, and how a change is accepted, are in the organization's
[GOVERNANCE.md](https://github.com/distronode-corporation/.github/blob/main/GOVERNANCE.md).

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
